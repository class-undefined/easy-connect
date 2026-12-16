use anyhow::{Context, Result, bail};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::process::Command;
use std::{collections::BTreeSet, net::Ipv4Addr, sync::Mutex};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Cidr {
    network: u32,
    prefix: u8,
}

impl Cidr {
    pub fn parse(value: &str) -> Result<Self> {
        let (address, prefix) = value.split_once('/').context("CIDR requires prefix")?;
        let address: Ipv4Addr = address.parse()?;
        let prefix: u8 = prefix.parse()?;
        if !(1..=32).contains(&prefix) {
            bail!("TUN does not accept a default route");
        }
        let mask = u32::MAX << (32 - prefix);
        let network = u32::from(address);
        if network & mask != network {
            bail!("CIDR must use its network address");
        }
        Ok(Self { network, prefix })
    }
    pub fn host(ip: Ipv4Addr) -> Self {
        Self {
            network: u32::from(ip),
            prefix: 32,
        }
    }
    pub fn contains(self, ip: Ipv4Addr) -> bool {
        u32::from(ip) & (u32::MAX << (32 - self.prefix)) == self.network
    }
    pub fn without(self, ip: Ipv4Addr) -> Vec<Self> {
        if !self.contains(ip) {
            return vec![self];
        }
        if self.prefix == 32 {
            return Vec::new();
        }
        let left = Self {
            network: self.network,
            prefix: self.prefix + 1,
        };
        let right = Self {
            network: self.network | (1 << (31 - self.prefix)),
            prefix: self.prefix + 1,
        };
        [left.without(ip), right.without(ip)].concat()
    }
    pub fn text(self) -> String {
        format!("{}/{}", Ipv4Addr::from(self.network), self.prefix)
    }
    #[cfg(any(target_os = "linux", test))]
    pub fn overlaps(self, other: Self) -> bool {
        self.contains(Ipv4Addr::from(other.network)) || other.contains(Ipv4Addr::from(self.network))
    }
}

pub fn plan_routes(
    values: &BTreeSet<String>,
    dns: &[Ipv4Addr],
    excluded: &BTreeSet<Ipv4Addr>,
) -> Result<Vec<Cidr>> {
    let mut routes = BTreeSet::new();
    for value in values {
        routes.insert(Cidr::parse(value)?);
    }
    for ip in dns {
        if excluded.contains(ip) {
            bail!("VPN DNS overlaps a protected outer address");
        }
        routes.insert(Cidr::host(*ip));
    }
    let mut result = BTreeSet::new();
    for cidr in routes {
        let mut fragments = vec![cidr];
        for ip in excluded {
            fragments = fragments.into_iter().flat_map(|c| c.without(*ip)).collect();
        }
        result.extend(fragments);
    }
    // More-specific routes first make overlap handling deterministic.
    let mut result: Vec<_> = result.into_iter().collect();
    result.sort_by_key(|c| (std::cmp::Reverse(c.prefix), c.network));
    let mut minimized: Vec<Cidr> = Vec::new();
    for cidr in &result {
        if !result
            .iter()
            .any(|other| other.prefix < cidr.prefix && other.contains(Ipv4Addr::from(cidr.network)))
        {
            minimized.push(*cidr);
        }
    }
    if minimized.len() > 4096 {
        bail!("too many TUN routes");
    }
    Ok(minimized)
}

pub trait RouteCommands: Send + Sync {
    fn change(&self, add: bool, cidr: Cidr, interface: &str) -> Result<()>;
    fn snapshot(&self) -> Result<Option<BTreeSet<(Cidr, String)>>> {
        Ok(None)
    }
}

/// macOS netstat abbreviates networks (e.g. `198.18/16`, `10/8`).
#[cfg(any(target_os = "macos", test))]
fn table_cidr(value: &str) -> Result<Cidr> {
    let (address, explicit_prefix) = value
        .split_once('/')
        .map_or((value, None), |(a, p)| (a, Some(p)));
    if address == "default" {
        bail!("default route is not a resource route");
    }
    let octets: Vec<u8> = address
        .split('.')
        .map(str::parse)
        .collect::<std::result::Result<_, _>>()?;
    if octets.is_empty() || octets.len() > 4 {
        bail!("invalid route-table destination");
    }
    let prefix = match explicit_prefix {
        Some(prefix) => prefix.parse()?,
        None => (octets.len() * 8) as u8,
    };
    let mut full = [0_u8; 4];
    full[..octets.len()].copy_from_slice(&octets);
    Cidr::parse(&format!("{}/{prefix}", Ipv4Addr::from(full)))
}

#[cfg(any(target_os = "macos", test))]
fn parse_route_table(text: &str) -> Result<BTreeSet<(Cidr, String)>> {
    let mut interface_column = None;
    let mut routes = BTreeSet::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.first() == Some(&"Destination") {
            interface_column = fields.iter().position(|field| *field == "Netif");
            continue;
        }
        if let Some(column) = interface_column
            && fields.len() > column
            && let Ok(cidr) = table_cidr(fields[0])
        {
            routes.insert((cidr, fields[column].to_owned()));
        }
    }
    if interface_column.is_none() {
        bail!("macOS route table format was not recognized");
    }
    Ok(routes)
}

pub struct SystemRoutes;
impl RouteCommands for SystemRoutes {
    #[cfg(target_os = "linux")]
    fn change(&self, add: bool, cidr: Cidr, interface: &str) -> Result<()> {
        let output = Command::new("ip")
            .args([
                "-4",
                "route",
                if add { "add" } else { "del" },
                &cidr.text(),
                "dev",
                interface,
            ])
            .output()
            .context("cannot execute iproute2")?;
        if !output.status.success() {
            bail!(
                "Linux route operation failed: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }
    #[cfg(target_os = "linux")]
    fn snapshot(&self) -> Result<Option<BTreeSet<(Cidr, String)>>> {
        let output = Command::new("ip")
            .args(["-4", "-j", "route", "show", "table", "main"])
            .output()?;
        if !output.status.success() {
            bail!("cannot inspect Linux route table");
        }
        Ok(Some(parse_linux_route_table(&String::from_utf8(
            output.stdout,
        )?)?))
    }
    #[cfg(target_os = "macos")]
    fn change(&self, add: bool, cidr: Cidr, interface: &str) -> Result<()> {
        let output = Command::new("/sbin/route")
            .args([
                "-n",
                if add { "add" } else { "delete" },
                "-inet",
                "-net",
                &cidr.text(),
                "-interface",
                interface,
            ])
            .output()
            .context("cannot execute route")?;
        if !output.status.success() {
            bail!(
                "route {} {} via {} failed: {}",
                if add { "add" } else { "delete" },
                cidr.text(),
                interface,
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(())
    }
    #[cfg(target_os = "macos")]
    fn snapshot(&self) -> Result<Option<BTreeSet<(Cidr, String)>>> {
        let output = Command::new("/usr/sbin/netstat")
            .args(["-rn", "-f", "inet"])
            .env("LC_ALL", "C")
            .output()
            .context("cannot read kernel route table")?;
        if !output.status.success() {
            bail!("cannot read kernel route table");
        }
        Ok(Some(parse_route_table(&String::from_utf8(output.stdout)?)?))
    }
    #[cfg(target_os = "windows")]
    fn change(&self, add: bool, cidr: Cidr, interface: &str) -> Result<()> {
        let prefix = format!("prefix={}", cidr.text());
        let target = format!("interface={interface}");
        let attempts = if add { 5 } else { 1 };
        let mut last_error = String::new();
        for attempt in 0..attempts {
            let mut command = crate::windows::command("netsh.exe");
            command.args([
                "interface",
                "ipv4",
                if add { "add" } else { "delete" },
                "route",
                &prefix,
                &target,
                "store=active",
            ]);
            if add {
                command.args(["nexthop=0.0.0.0", "metric=1"]);
            }
            let output = command.output()?;
            if output.status.success() {
                return Ok(());
            }
            // A reopened Wintun adapter or retry after a race may already carry
            // this exact route on our interface; treat that as installed.
            if add
                && self
                    .snapshot()
                    .ok()
                    .flatten()
                    .is_some_and(|table| table.contains(&(cidr, interface.to_owned())))
            {
                return Ok(());
            }
            let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
            let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
            let detail = match (stdout.is_empty(), stderr.is_empty()) {
                (false, false) => format!("{stdout}; {stderr}"),
                (false, true) => stdout,
                (true, false) => stderr,
                (true, true) => "no output".into(),
            };
            last_error = format!(
                "exit {:?} ({} {} on interface {}): {detail}",
                output.status.code(),
                if add { "add" } else { "delete" },
                cidr.text(),
                interface
            );
            if attempt + 1 < attempts {
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
        }
        bail!("Windows route operation failed: {last_error}");
    }
    #[cfg(target_os = "windows")]
    fn snapshot(&self) -> Result<Option<BTreeSet<(Cidr, String)>>> {
        let output = crate::windows::powershell(
            "ConvertTo-Json -Compress -InputObject @(Get-NetRoute -AddressFamily IPv4 -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Select-Object DestinationPrefix,InterfaceAlias,InterfaceIndex)",
        )?;
        if !output.status.success() {
            bail!(
                "cannot inspect Windows route table: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(Some(parse_windows_route_table(&output.stdout)?))
    }
}

pub struct RouteManager<R: RouteCommands = SystemRoutes> {
    commands: R,
    interface: String,
    excluded: BTreeSet<Ipv4Addr>,
    installed: Vec<Cidr>,
}

impl<R: RouteCommands> RouteManager<R> {
    pub fn install(
        commands: R,
        interface: String,
        excluded: BTreeSet<Ipv4Addr>,
        routes: Vec<Cidr>,
    ) -> Result<Self> {
        let mut owner = Self {
            commands,
            interface,
            excluded,
            installed: Vec::new(),
        };
        for route in routes {
            owner.add(route)?;
        }
        owner.audit_and_repair()?;
        Ok(owner)
    }
    fn add(&mut self, cidr: Cidr) -> Result<()> {
        self.commands.change(true, cidr, &self.interface)?;
        self.installed.push(cidr);
        Ok(())
    }
    pub fn permits(&self, ip: Ipv4Addr) -> bool {
        !self.excluded.contains(&ip) && self.installed.iter().any(|c| c.contains(ip))
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    pub fn ensure_hosts(&mut self, addresses: &[Ipv4Addr]) -> Result<()> {
        for ip in addresses {
            if self.excluded.contains(ip)
                || ip.is_unspecified()
                || ip.is_loopback()
                || ip.is_multicast()
                || ip.is_broadcast()
            {
                bail!("DNS answer points to a protected or invalid TUN destination");
            }
            if !self.permits(*ip) {
                if self.installed.len() >= 4096 {
                    bail!("dynamic TUN route limit exceeded");
                }
                self.add(Cidr::host(*ip))?;
            }
        }
        Ok(())
    }
    pub fn clear(&mut self) {
        let snapshot = match self.commands.snapshot() {
            Ok(snapshot) => snapshot,
            Err(error) => {
                eprintln!(
                    "Cannot verify route ownership during cleanup; closing utun will remove its routes: {error}"
                );
                self.installed.clear();
                return;
            }
        };
        for cidr in self.installed.drain(..).rev() {
            // An external writer may have removed/replaced this route. Never delete theirs.
            if let Some(snapshot) = &snapshot
                && !snapshot.contains(&(cidr, self.interface.clone()))
            {
                continue;
            }
            if let Err(error) = self.commands.change(false, cidr, &self.interface) {
                eprintln!("TUN route cleanup: {error}");
            }
        }
    }
    pub fn audit_and_repair(&mut self) -> Result<usize> {
        let Some(snapshot) = self.commands.snapshot()? else {
            return Ok(0);
        };
        let mut restored = 0;
        for cidr in &self.installed {
            if !snapshot.contains(&(*cidr, self.interface.clone())) {
                // `add` preserves conflicting routes; it never changes or flushes them.
                self.commands
                    .change(true, *cidr, &self.interface)
                    .with_context(|| format!("cannot restore missing TUN route {}", cidr.text()))?;
                restored += 1;
            }
        }
        if restored > 0 {
            let verified = self
                .commands
                .snapshot()?
                .context("route verification unavailable")?;
            let missing: Vec<_> = self
                .installed
                .iter()
                .filter(|cidr| !verified.contains(&(**cidr, self.interface.clone())))
                .map(|c| c.text())
                .collect();
            if !missing.is_empty() {
                bail!(
                    "TUN routes vanished after installation: {}",
                    missing.join(", ")
                );
            }
        }
        Ok(restored)
    }
}
impl<R: RouteCommands> Drop for RouteManager<R> {
    fn drop(&mut self) {
        self.clear();
    }
}

pub fn physical_gateway(peer: Ipv4Addr) -> Result<Option<Ipv4Addr>> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["-4", "-j", "route", "get", &peer.to_string()])
            .output()?;
        if !output.status.success() {
            bail!("cannot inspect Linux VPN outer route");
        }
        let rows: serde_json::Value = serde_json::from_slice(&output.stdout)?;
        Ok(rows
            .as_array()
            .context("invalid Linux route lookup")?
            .iter()
            .find_map(|row| row["gateway"].as_str().and_then(|value| value.parse().ok())))
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/sbin/route")
            .args(["-n", "get", "-inet", &peer.to_string()])
            .output()?;
        if !output.status.success() {
            bail!("cannot inspect outer VPN route");
        }
        let text = String::from_utf8(output.stdout)?;
        Ok(text.lines().find_map(|l| {
            l.trim()
                .strip_prefix("gateway:")
                .and_then(|v| v.trim().parse().ok())
        }))
    }
    #[cfg(target_os = "windows")]
    {
        let script = format!(
            "Find-NetRoute -RemoteIPAddress '{peer}' | Where-Object {{ $_.NextHop -and $_.NextHop -ne '0.0.0.0' }} | Select-Object -First 1 -ExpandProperty NextHop"
        );
        let output = crate::windows::powershell(&script)?;
        if !output.status.success() {
            bail!(
                "cannot inspect Windows VPN outer route: {}",
                String::from_utf8_lossy(&output.stderr).trim()
            );
        }
        Ok(String::from_utf8_lossy(&output.stdout).trim().parse().ok())
    }
}

/// Best-effort lookup of the system default IPv4 gateway so local TUN proxies
/// (which intercept `physical_gateway(peer)` with a synthetic TUN address) do
/// not hide the underlying physical router from exclusion.
pub fn default_gateway() -> Option<Ipv4Addr> {
    #[cfg(target_os = "linux")]
    {
        let output = Command::new("ip")
            .args(["-4", "-j", "route", "show", "default"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let rows: serde_json::Value = serde_json::from_slice(&output.stdout).ok()?;
        rows.as_array()?
            .iter()
            .find_map(|row| row["gateway"].as_str().and_then(|value| value.parse().ok()))
            .filter(|ip: &Ipv4Addr| !ip.is_unspecified() && !ip.is_loopback())
    }
    #[cfg(target_os = "macos")]
    {
        let output = Command::new("/sbin/route")
            .args(["-n", "get", "-inet", "default"])
            .output()
            .ok()?;
        if !output.status.success() {
            return None;
        }
        let text = String::from_utf8(output.stdout).ok()?;
        text.lines()
            .find_map(|l| {
                l.trim()
                    .strip_prefix("gateway:")
                    .and_then(|v| v.trim().parse::<Ipv4Addr>().ok())
            })
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
    }
    #[cfg(target_os = "windows")]
    {
        let output = crate::windows::powershell(
            "Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -PolicyStore ActiveStore -ErrorAction SilentlyContinue | Where-Object { $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object { $_.RouteMetric + $_.InterfaceMetric } | Select-Object -First 1 -ExpandProperty NextHop",
        )
        .ok()?;
        if !output.status.success() {
            return None;
        }
        String::from_utf8_lossy(&output.stdout)
            .trim()
            .parse::<Ipv4Addr>()
            .ok()
            .filter(|ip| !ip.is_unspecified() && !ip.is_loopback())
    }
}

#[cfg(any(target_os = "windows", test))]
fn parse_windows_route_table(bytes: &[u8]) -> Result<BTreeSet<(Cidr, String)>> {
    let value: serde_json::Value = serde_json::from_slice(bytes)?;
    let values = match value {
        serde_json::Value::Array(rows) => rows,
        serde_json::Value::Null => vec![],
        value => vec![value],
    };
    let mut table = BTreeSet::new();
    for row in values {
        let Some(prefix) = row["DestinationPrefix"].as_str() else {
            continue;
        };
        // Prefer numeric InterfaceIndex so renamed adapters with spaces or
        // localized aliases (e.g. "EasyConnectRust 2") match unambiguously.
        let interface = row["InterfaceIndex"]
            .as_u64()
            .map(|index| index.to_string())
            .or_else(|| {
                row["InterfaceIndex"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            })
            .or_else(|| {
                row["InterfaceAlias"]
                    .as_str()
                    .filter(|s| !s.is_empty())
                    .map(str::to_owned)
            });
        if let Some(interface) = interface
            && let Ok(cidr) = Cidr::parse(prefix)
        {
            table.insert((cidr, interface));
        }
    }
    Ok(table)
}

#[cfg(any(target_os = "linux", test))]
fn parse_linux_route_table(text: &str) -> Result<BTreeSet<(Cidr, String)>> {
    let rows: serde_json::Value = serde_json::from_str(text)?;
    let mut routes = BTreeSet::new();
    for row in rows.as_array().context("invalid Linux route table")? {
        let (Some(destination), Some(interface)) = (row["dst"].as_str(), row["dev"].as_str())
        else {
            continue;
        };
        if destination == "default" {
            continue;
        }
        let destination = if destination.contains('/') {
            destination.to_owned()
        } else {
            format!("{destination}/32")
        };
        if let Ok(cidr) = Cidr::parse(&destination) {
            routes.insert((cidr, interface.to_owned()));
        }
    }
    Ok(routes)
}

pub trait RoutingTable: Send {
    fn permits(&self, ip: Ipv4Addr) -> bool;
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    fn ensure_hosts(&mut self, addresses: &[Ipv4Addr]) -> Result<()>;
    fn clear(&mut self);
    fn audit_and_repair(&mut self) -> Result<usize> {
        Ok(0)
    }
}

impl<R: RouteCommands> RoutingTable for RouteManager<R> {
    fn permits(&self, ip: Ipv4Addr) -> bool {
        self.permits(ip)
    }
    #[cfg(any(target_os = "macos", target_os = "windows"))]
    fn ensure_hosts(&mut self, addresses: &[Ipv4Addr]) -> Result<()> {
        self.ensure_hosts(addresses)
    }
    fn clear(&mut self) {
        self.clear();
    }
    fn audit_and_repair(&mut self) -> Result<usize> {
        self.audit_and_repair()
    }
}

pub type SharedRoutes = std::sync::Arc<Mutex<Box<dyn RoutingTable>>>;

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    #[cfg(target_os = "windows")]
    #[test]
    fn windows_route_snapshot_reads_existing_routes_without_elevation() -> Result<()> {
        let table = SystemRoutes
            .snapshot()?
            .expect("Windows provides a snapshot");
        assert!(
            table
                .iter()
                .any(|(cidr, _)| cidr.contains(Ipv4Addr::LOCALHOST))
        );
        Ok(())
    }
    #[test]
    fn parses_windows_routes_preferring_interface_index_over_alias() {
        let rows = br#"[
            {"DestinationPrefix":"10.0.0.0/8","InterfaceAlias":"EasyConnectRust 2","InterfaceIndex":17},
            {"DestinationPrefix":"192.0.2.5/32","InterfaceAlias":"LegacyAlias"},
            {"DestinationPrefix":"0.0.0.0/0","InterfaceAlias":"Wi-Fi","InterfaceIndex":4}
        ]"#;
        let parsed = parse_windows_route_table(rows).unwrap();
        assert!(parsed.contains(&(Cidr::parse("10.0.0.0/8").unwrap(), "17".into())));
        assert!(parsed.contains(&(
            Cidr::host("192.0.2.5".parse().unwrap()),
            "LegacyAlias".into()
        )));
        assert_eq!(parsed.len(), 2);
        let single =
            br#"{"DestinationPrefix":"10.1.0.0/16","InterfaceAlias":"VPN","InterfaceIndex":9}"#;
        let parsed_single = parse_windows_route_table(single).unwrap();
        assert!(parsed_single.contains(&(Cidr::parse("10.1.0.0/16").unwrap(), "9".into())));
        assert!(parse_windows_route_table(b"null").unwrap().is_empty());
    }
    #[test]
    fn parses_linux_routes_and_preserves_interface_ownership() {
        let table = r#"[{"dst":"default","gateway":"192.0.2.1","dev":"eth0"},{"dst":"10.8.0.0/16","dev":"ectun0"},{"dst":"192.0.2.7","dev":"eth0"}]"#;
        let routes = parse_linux_route_table(table).unwrap();
        assert!(routes.contains(&(Cidr::parse("10.8.0.0/16").unwrap(), "ectun0".into())));
        assert!(routes.contains(&(Cidr::host("192.0.2.7".parse().unwrap()), "eth0".into())));
        assert_eq!(routes.len(), 2);
        assert!(
            Cidr::parse("100.64.0.0/10")
                .unwrap()
                .overlaps(Cidr::parse("100.64.0.7/32").unwrap())
        );
    }
    #[test]
    fn parses_macos_abbreviated_network_and_host_routes() {
        let table = "Routing tables\nInternet:\nDestination Gateway Flags Netif Expire\ndefault 1.2.3.4 UGSc en0\n198.18/16 utun10 USc utun10\n198.51.100.2 utun10 UHS utun10\n10/8 link#2 UCS en0\n";
        let parsed = parse_route_table(table).unwrap();
        assert!(parsed.contains(&(Cidr::parse("198.18.0.0/16").unwrap(), "utun10".into())));
        assert!(parsed.contains(&(Cidr::host("198.51.100.2".parse().unwrap()), "utun10".into())));
        assert!(parsed.contains(&(Cidr::parse("10.0.0.0/8").unwrap(), "en0".into())));
        assert!(parse_route_table("unexpected output").is_err());
    }
    struct Kernel {
        table: Arc<Mutex<BTreeSet<(Cidr, String)>>>,
        events: Arc<Mutex<Vec<(bool, String)>>>,
    }
    impl RouteCommands for Kernel {
        fn change(&self, add: bool, cidr: Cidr, interface: &str) -> Result<()> {
            self.events.lock().unwrap().push((add, cidr.text()));
            let mut table = self.table.lock().unwrap();
            if add {
                if table.iter().any(|(existing, _)| *existing == cidr) {
                    bail!("conflicting route");
                }
                table.insert((cidr, interface.into()));
            } else {
                table.remove(&(cidr, interface.into()));
            }
            Ok(())
        }
        fn snapshot(&self) -> Result<Option<BTreeSet<(Cidr, String)>>> {
            Ok(Some(self.table.lock().unwrap().clone()))
        }
    }
    #[test]
    fn restores_externally_removed_subnet_and_preserves_replaced_routes() {
        let cidr = Cidr::parse("198.51.100.0/24").unwrap();
        let table = Arc::new(Mutex::new(BTreeSet::new()));
        let events = Arc::new(Mutex::new(Vec::new()));
        let kernel = Kernel {
            table: table.clone(),
            events: events.clone(),
        };
        let mut manager =
            RouteManager::install(kernel, "utun10".into(), BTreeSet::new(), vec![cidr]).unwrap();
        table.lock().unwrap().clear();
        assert_eq!(manager.audit_and_repair().unwrap(), 1);
        assert!(table.lock().unwrap().contains(&(cidr, "utun10".into())));
        table.lock().unwrap().clear();
        table.lock().unwrap().insert((cidr, "en0".into()));
        assert!(manager.audit_and_repair().is_err());
        events.lock().unwrap().clear();
        drop(manager);
        assert!(events.lock().unwrap().is_empty());
        assert!(table.lock().unwrap().contains(&(cidr, "en0".into())));
    }
    #[test]
    fn excludes_outer_server_without_losing_its_neighbors() {
        let peer = "198.18.77.32".parse().unwrap();
        let routes = plan_routes(
            &BTreeSet::from(["198.18.0.0/16".into()]),
            &[],
            &BTreeSet::from([peer]),
        )
        .unwrap();
        assert!(!routes.iter().any(|c| c.contains(peer)));
        for neighbor in [
            "198.18.77.31",
            "198.18.77.33",
            "198.18.0.0",
            "198.18.255.255",
        ] {
            assert!(routes.iter().any(|c| c.contains(neighbor.parse().unwrap())));
        }
        assert!(
            !routes
                .iter()
                .any(|c| c.contains("198.19.0.1".parse().unwrap()))
        );
    }
    #[test]
    fn includes_dns_and_deduplicates_overlaps() {
        let routes = plan_routes(
            &BTreeSet::from(["10.0.0.0/8".into(), "10.1.0.0/16".into()]),
            &["10.2.0.53".parse().unwrap(), "192.0.2.53".parse().unwrap()],
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(routes.len(), 2);
        assert!(Cidr::parse("0.0.0.0/0").is_err());
        assert!(Cidr::parse("10.0.1.0/16").is_err());
    }
    struct Fake {
        events: Arc<Mutex<Vec<(bool, String)>>>,
        fail: Option<Cidr>,
    }
    impl RouteCommands for Fake {
        fn change(&self, add: bool, cidr: Cidr, _: &str) -> Result<()> {
            self.events.lock().unwrap().push((add, cidr.text()));
            if add && self.fail == Some(cidr) {
                bail!("existing route must not be replaced");
            }
            Ok(())
        }
    }
    #[test]
    fn setup_failure_rolls_back_only_owned_routes() {
        let first = Cidr::parse("10.0.0.0/8").unwrap();
        let second = Cidr::parse("192.0.2.0/24").unwrap();
        let events = Arc::new(Mutex::new(Vec::new()));
        assert!(
            RouteManager::install(
                Fake {
                    events: events.clone(),
                    fail: Some(second)
                },
                "utun9".into(),
                BTreeSet::new(),
                vec![first, second]
            )
            .is_err()
        );
        assert_eq!(
            *events.lock().unwrap(),
            vec![
                (true, first.text()),
                (true, second.text()),
                (false, first.text())
            ]
        );
    }
}
