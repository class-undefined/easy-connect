use anyhow::{Result, bail};
use std::net::Ipv4Addr;

pub struct SplitDns {
    comment: String,
}
fn powershell(script: &str) -> Result<()> {
    let output = crate::windows::powershell(script)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        let stdout = String::from_utf8_lossy(&output.stdout);
        let detail = if stderr.trim().is_empty() {
            stdout.trim()
        } else {
            stderr.trim()
        };
        bail!("Windows split DNS operation failed: {detail}");
    }
    Ok(())
}
pub fn cleanup_pid(pid: u32) -> Result<()> {
    powershell(&format!(
        "$rules = @(Get-DnsClientNrptRule -ErrorAction SilentlyContinue | Where-Object {{ $_.Comment -eq 'EasyConnect:{pid}' }}); if ($rules.Count -gt 0) {{ $rules | Remove-DnsClientNrptRule -Force -ErrorAction Stop }}"
    ))
}
impl SplitDns {
    pub fn install(_: &str, bind_ip: Ipv4Addr, port: u16, domains: &[String]) -> Result<Self> {
        if !bind_ip.is_loopback() {
            bail!("Windows system DNS must bind to a loopback address");
        }
        if port != 53 {
            bail!("Windows system DNS requires local port 53");
        }
        let owner = Self {
            comment: format!("EasyConnect:{}", std::process::id()),
        };
        if domains.is_empty() {
            return Ok(owner);
        }
        let mut statements = Vec::with_capacity(domains.len());
        for domain in domains {
            if domain.is_empty()
                || !domain
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
            {
                bail!("invalid DNS match domain");
            }
            statements.push(format!(
                "Add-DnsClientNrptRule -Namespace '.{domain}' -NameServers '{bind_ip}' -Comment '{}' -ErrorAction Stop | Out-Null",
                owner.comment
            ));
        }
        // Install all NRPT rules in one PowerShell invocation instead of cold-starting
        // powershell.exe once per domain. On partial failure, Drop cleans up by comment.
        powershell(&statements.join("; "))?;
        Ok(owner)
    }
}
impl Drop for SplitDns {
    fn drop(&mut self) {
        if let Err(error) = cleanup_pid(std::process::id()) {
            eprintln!("Split DNS cleanup: {error}");
        }
    }
}
