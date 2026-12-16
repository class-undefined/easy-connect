use crate::engine::ip_packet::{push_and_extract_ipv4, validate_ipv4_packet};
use crate::modern::ModernSessionId;
use crate::modern::{
    ModernCommand, ModernControlRequest, ModernToken, ModernTokenAcquisition, parse_address_reply,
    parse_lan_address_reply, validate_channel_reply,
};
use crate::session_renewal::{self, MaintenanceStatus};
use crate::special_tls11::SpecialTls11Stream;
use crate::{Error, Result};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpStream};
use std::sync::{
    Arc, Condvar, Mutex,
    atomic::{AtomicBool, Ordering},
};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

// svpnservice 7.6.7: command idle >30 seconds then every 5 seconds;
// data ICMP heartbeat after >30 seconds without a send; receive silence >60 seconds
// refreshes the data channels. See docs/connection-maintenance.md.
const COMMAND_IDLE: Duration = Duration::from_secs(35);
const SEND_IDLE: Duration = Duration::from_secs(31);
// These are local recovery budgets, not claimed official constants.
const ACK_TIMEOUT: Duration = Duration::from_secs(10);
const DATA_ACK_TIMEOUT: Duration = Duration::from_secs(95);
const RECEIVE_IDLE_REFRESH: Duration = Duration::from_secs(65);
const TX_STALL_TIMEOUT: Duration = Duration::from_secs(12);
const TX_STALL_MIN_PACKETS: u32 = 2;
const TX_STALL_COOLDOWN: Duration = Duration::from_secs(30);
const TX_STALL_MAX_COOLDOWN: Duration = Duration::from_secs(60);
const RETRY_DELAYS: [Duration; 3] = [
    Duration::from_secs(3),
    Duration::from_secs(5),
    Duration::from_secs(10),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Control = 0,
    Send = 1,
    Receive = 2,
}

/// Transport abstraction also allows scripted fault/recovery tests without a VPN login.
trait Records: Send {
    fn write(&mut self, bytes: &[u8]) -> Result<()>;
    fn read(&mut self, maximum: usize) -> Result<Zeroizing<Vec<u8>>>;
    fn wait(&self, timeout: Duration) -> Result<bool>;
}
impl Records for SpecialTls11Stream {
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        self.write_application_data(bytes)
    }
    fn read(&mut self, maximum: usize) -> Result<Zeroizing<Vec<u8>>> {
        self.read_application_data(maximum)
    }
    fn wait(&self, timeout: Duration) -> Result<bool> {
        self.wait_readable(timeout)
    }
}

type Dial = dyn Fn(Kind, &Shared) -> Result<Box<dyn Records>> + Send + Sync;

#[derive(Clone, Copy, Debug)]
struct LivenessPolicy {
    send_idle: Duration,
    data_ack_timeout: Duration,
    receive_idle_refresh: Duration,
    tx_stall_timeout: Duration,
    tx_stall_min_packets: u32,
    tx_stall_cooldown: Duration,
    tx_stall_max_cooldown: Duration,
}

impl Default for LivenessPolicy {
    fn default() -> Self {
        Self {
            send_idle: SEND_IDLE,
            data_ack_timeout: DATA_ACK_TIMEOUT,
            receive_idle_refresh: RECEIVE_IDLE_REFRESH,
            tx_stall_timeout: TX_STALL_TIMEOUT,
            tx_stall_min_packets: TX_STALL_MIN_PACKETS,
            tx_stall_cooldown: TX_STALL_COOLDOWN,
            tx_stall_max_cooldown: TX_STALL_MAX_COOLDOWN,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum LivenessAction {
    HeartbeatTimeout,
    TxStall,
    IdleRefresh,
}

struct ReceiveLiveness {
    policy: LivenessPolicy,
    heartbeat_supported: bool,
    heartbeat_pending: Option<Instant>,
    last_receive: Instant,
    unanswered_tx_since: Option<Instant>,
    unanswered_tx_packets: u32,
    stall_cooldown_until: Option<Instant>,
    stall_streak: u32,
}

impl ReceiveLiveness {
    fn new(now: Instant, policy: LivenessPolicy) -> Self {
        Self {
            policy,
            heartbeat_supported: false,
            heartbeat_pending: None,
            last_receive: now,
            unanswered_tx_since: None,
            unanswered_tx_packets: 0,
            stall_cooldown_until: None,
            stall_streak: 0,
        }
    }

    fn record_real_send(&mut self, now: Instant) -> bool {
        if self.stall_cooldown_until.is_some_and(|until| now < until) {
            return false;
        }
        self.stall_cooldown_until = None;
        self.unanswered_tx_since.get_or_insert(now);
        let previous = self.unanswered_tx_packets;
        self.unanswered_tx_packets = previous.saturating_add(1);
        previous < self.policy.tx_stall_min_packets
            && self.unanswered_tx_packets >= self.policy.tx_stall_min_packets
    }

    fn heartbeat_sent(&mut self, now: Instant) {
        // Learn support from a valid reply before using it as a heartbeat-ack signal.
        // Gateways that do not echo these probes are covered by IdleRefresh and TxStall.
        if self.heartbeat_supported && self.heartbeat_pending.is_none() {
            self.heartbeat_pending = Some(now + self.policy.data_ack_timeout);
        }
    }

    fn observe(&mut self, now: Instant, heartbeat_reply: bool) {
        self.heartbeat_supported |= heartbeat_reply;
        // Any authenticated IPv4 traffic proves the receive path is alive.
        self.heartbeat_pending = None;
        self.last_receive = now;
        self.unanswered_tx_since = None;
        self.unanswered_tx_packets = 0;
        self.stall_cooldown_until = None;
        self.stall_streak = 0;
    }

    fn receive_reconnected(&mut self, now: Instant) {
        // Reset per-socket silence/pending counters without clearing stall cooldown,
        // so probing a genuinely offline intranet host cannot loop refreshes.
        self.heartbeat_pending = None;
        self.last_receive = now;
        self.unanswered_tx_since = None;
        self.unanswered_tx_packets = 0;
    }

    fn poll(&mut self, now: Instant) -> Option<LivenessAction> {
        if self
            .heartbeat_pending
            .is_some_and(|deadline| now >= deadline)
        {
            self.heartbeat_pending = None;
            self.last_receive = now;
            return Some(LivenessAction::HeartbeatTimeout);
        }
        if self.unanswered_tx_packets >= self.policy.tx_stall_min_packets
            && self
                .unanswered_tx_since
                .is_some_and(|since| now >= since + self.policy.tx_stall_timeout)
        {
            let shift = self.stall_streak.min(4);
            let cooldown = self
                .policy
                .tx_stall_cooldown
                .saturating_mul(1_u32 << shift)
                .min(self.policy.tx_stall_max_cooldown);
            self.stall_streak = self.stall_streak.saturating_add(1);
            self.stall_cooldown_until = Some(now + cooldown);
            self.unanswered_tx_since = None;
            self.unanswered_tx_packets = 0;
            self.last_receive = now;
            return Some(LivenessAction::TxStall);
        }
        if !self.heartbeat_supported && now >= self.last_receive + self.policy.receive_idle_refresh
        {
            self.last_receive = now;
            return Some(LivenessAction::IdleRefresh);
        }
        None
    }

    fn next_deadline(&self) -> Option<Instant> {
        let mut earliest = self.heartbeat_pending;
        if self.unanswered_tx_packets >= self.policy.tx_stall_min_packets
            && let Some(since) = self.unanswered_tx_since
        {
            let deadline = since + self.policy.tx_stall_timeout;
            earliest = Some(earliest.map_or(deadline, |current| current.min(deadline)));
        }
        if !self.heartbeat_supported {
            let deadline = self.last_receive + self.policy.receive_idle_refresh;
            earliest = Some(earliest.map_or(deadline, |current| current.min(deadline)));
        }
        earliest
    }
}

struct Shared {
    stopped: AtomicBool,
    receive_refresh: AtomicBool,
    sockets: Mutex<[Option<TcpStream>; 3]>,
    wake: Condvar,
    activity: Mutex<Instant>,
    receive_liveness: Mutex<ReceiveLiveness>,
    events: tokio::sync::mpsc::Sender<()>,
    token: ModernToken,
    address: Ipv4Addr,
    heartbeat_target: Option<Ipv4Addr>,
    peer: SocketAddr,
    dial: Arc<Dial>,
    retry_delays: Vec<Duration>,
    renewal: Mutex<Option<MaintenanceStatus>>,
}
impl Shared {
    fn running(&self) -> bool {
        !self.stopped.load(Ordering::Acquire)
    }
    fn heartbeat_target(&self) -> Option<Ipv4Addr> {
        self.heartbeat_target.or(match self.peer.ip() {
            std::net::IpAddr::V4(ip) => Some(ip),
            std::net::IpAddr::V6(_) => None,
        })
    }
    fn register(&self, kind: Kind, socket: &TcpStream) -> Result<()> {
        let mut sockets = self
            .sockets
            .lock()
            .map_err(|_| Error("VPN socket lock poisoned".into()))?;
        if !self.running() {
            let _ = socket.shutdown(Shutdown::Both);
            return Err(Error("VPN transport stopped".into()));
        }
        if let Some(old) = sockets[kind as usize].replace(socket.try_clone()?) {
            let _ = old.shutdown(Shutdown::Both);
        }
        if kind == Kind::Receive {
            self.receive_liveness
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .receive_reconnected(Instant::now());
        }
        Ok(())
    }
    fn shutdown(&self) {
        // Serialize the flag with the condition variable predicate to prevent a
        // lost wake while a retry/idle worker is entering wait_timeout.
        let _activity = self.activity.lock().unwrap_or_else(|e| e.into_inner());
        self.stopped.store(true, Ordering::Release);
        self.wake.notify_all();
        let sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
        for socket in sockets.iter().flatten() {
            let _ = socket.shutdown(Shutdown::Both);
        }
        if let Some(renewal) = self
            .renewal
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .as_ref()
        {
            renewal.stop();
        }
    }
    fn fault(&self, kind: Kind) {
        if self.running() {
            let _ = self.events.try_send(()); // Coalesce simultaneous channel faults.
            eprintln!("VPN {kind:?} channel interrupted; recovering existing session");
        }
    }
    fn delay(&self, duration: Duration) -> bool {
        let lock = self.activity.lock().unwrap_or_else(|e| e.into_inner());
        let _ = self
            .wake
            .wait_timeout_while(lock, duration, |_| self.running());
        self.running()
    }
    fn invalidate_data(&self) {
        let sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
        if !self.running() {
            return;
        }
        self.receive_refresh.store(true, Ordering::Release);
        for socket in sockets[1..].iter().flatten() {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
    fn request_receive_refresh(&self) {
        let sockets = self.sockets.lock().unwrap_or_else(|e| e.into_inner());
        if !self.running() {
            return;
        }
        self.receive_refresh.store(true, Ordering::Release);
        if let Some(socket) = &sockets[Kind::Receive as usize] {
            let _ = socket.shutdown(Shutdown::Both);
        }
    }
    fn take_receive_refresh(&self) -> bool {
        self.receive_refresh.swap(false, Ordering::AcqRel)
    }
}

struct Channel {
    stream: Box<dyn Records>,
    kind: Kind,
    shared: Arc<Shared>,
}
impl Channel {
    /// Proactively replaces a channel without fault escalation or initial backoff.
    /// Returns `Ok(true)` if the direct dial failed and fell back to `recover()`.
    fn refresh(&mut self) -> Result<bool> {
        if !self.shared.running() {
            return Err(Error("VPN transport stopped".into()));
        }
        match (self.shared.dial)(self.kind, &self.shared) {
            Ok(stream) if self.shared.running() => {
                self.stream = stream;
                Ok(false)
            }
            Ok(_) => Err(Error("VPN transport stopped".into())),
            Err(error) => {
                if self.shared.running() {
                    eprintln!("VPN {:?} channel refresh failed: {error}", self.kind);
                }
                self.recover()?;
                Ok(true)
            }
        }
    }
    fn recover(&mut self) -> Result<()> {
        self.shared.fault(self.kind);
        for (attempt, delay) in self.shared.retry_delays.iter().enumerate() {
            if !self.shared.delay(*delay) {
                return Err(Error("VPN transport stopped".into()));
            }
            match (self.shared.dial)(self.kind, &self.shared) {
                Ok(stream) if self.shared.running() => {
                    self.stream = stream;
                    match self.kind {
                        Kind::Control => self.shared.invalidate_data(),
                        // A broken Send channel often accompanies a silently stale
                        // Receive socket (or gateway rebinding on Send reconnect).
                        Kind::Send => self.shared.request_receive_refresh(),
                        Kind::Receive => {}
                    }
                    eprintln!("VPN {:?} channel recovered", self.kind);
                    return Ok(());
                }
                Err(error) if self.shared.running() => {
                    eprintln!(
                        "VPN {:?} channel recovery attempt {} failed: {error}",
                        self.kind,
                        attempt + 1
                    );
                }
                _ => {}
            }
        }
        self.shared.shutdown();
        Err(Error(format!(
            "VPN {:?} channel recovery exhausted",
            self.kind
        )))
    }
    fn write(&mut self, bytes: &[u8]) -> Result<()> {
        if !self.shared.running() {
            return Err(Error("VPN transport stopped".into()));
        }
        if let Err(error) = self.stream.write(bytes) {
            if self.shared.running() {
                eprintln!("VPN {:?} channel write failed: {error}", self.kind);
            }
            self.recover()?;
            // Packet retransmission is bounded. TCP/UDP payload may have been
            // partially delivered before failure; higher protocols handle it.
            if let Err(error) = self.stream.write(bytes) {
                self.shared.fault(self.kind);
                self.shared.shutdown();
                return Err(error);
            }
        }
        Ok(())
    }
}

pub struct EasyConnectDataPlane {
    lease: AddressLease,
    sender: PacketSender,
    receiver: PacketReceiver,
    health_events: Option<tokio::sync::mpsc::Receiver<()>>,
}

impl EasyConnectDataPlane {
    pub fn connect(
        host: &str,
        acquisition: &ModernTokenAcquisition,
        timeout: Duration,
        pin: Option<&[u8; 32]>,
    ) -> Result<Self> {
        let peer = acquisition.peer_address();
        let leaf = *acquisition.verified_leaf_sha256();
        let token = acquisition.token().clone();
        let mut control = SpecialTls11Stream::connect(peer, host, timeout, &leaf, pin)?;
        control.write_application_data(
            ModernControlRequest::new(ModernCommand::RequestAddress, &token, None)?.as_bytes(),
        )?;
        let address_reply = control.read_application_data(128)?;
        let address = parse_address_reply(&address_reply)?;
        let heartbeat_target = parse_lan_address_reply(&address_reply);
        if address.is_unspecified() {
            return Err(Error(
                "gateway returned an unspecified virtual address".into(),
            ));
        }
        control.set_read_timeout(Some(timeout.min(Duration::from_secs(5))))?;
        let host = host.to_owned();
        let pin = pin.copied();
        let setup_timeout = timeout.min(Duration::from_secs(5));
        let dial: Arc<Dial> = Arc::new(move |kind, shared| {
            let mut stream = SpecialTls11Stream::connect_observed(
                peer,
                &host,
                setup_timeout,
                &leaf,
                pin.as_ref(),
                |socket| shared.register(kind, socket),
            )?;
            let command = match kind {
                Kind::Control => ModernCommand::Reconnect,
                Kind::Send => ModernCommand::Send,
                Kind::Receive => ModernCommand::Receive,
            };
            if !negotiate(&mut stream, kind, command, &shared.token, shared.address)? {
                // Official MakeCmdTunnel falls back to NEWCONNECT after reset.
                // Keep the same authenticated token; never submit credentials.
                stream = SpecialTls11Stream::connect_observed(
                    peer,
                    &host,
                    setup_timeout,
                    &leaf,
                    pin.as_ref(),
                    |socket| shared.register(kind, socket),
                )?;
                if !negotiate(
                    &mut stream,
                    kind,
                    ModernCommand::RequestAddress,
                    &shared.token,
                    shared.address,
                )? {
                    return Err(Error("gateway rejected command recovery".into()));
                }
            }
            if kind == Kind::Receive {
                stream.set_read_timeout(None)?;
            }
            Ok(Box::new(stream))
        });
        let (events, health_events) = tokio::sync::mpsc::channel(1);
        let now = Instant::now();
        let shared = Arc::new(Shared {
            stopped: AtomicBool::new(false),
            receive_refresh: AtomicBool::new(false),
            sockets: Mutex::new([None, None, None]),
            wake: Condvar::new(),
            activity: Mutex::new(now),
            receive_liveness: Mutex::new(ReceiveLiveness::new(now, LivenessPolicy::default())),
            events,
            token,
            address,
            heartbeat_target,
            peer,
            dial,
            retry_delays: RETRY_DELAYS.to_vec(),
            renewal: Mutex::new(None),
        });
        shared.register(Kind::Control, &control.shutdown_handle()?)?;
        // The lease guard cancels all sockets on partial setup failures, too.
        let mut lease = AddressLease {
            shared: shared.clone(),
            control: Some(Channel {
                stream: Box::new(control),
                kind: Kind::Control,
                shared: shared.clone(),
            }),
            workers: Vec::new(),
        };
        let send = (shared.dial)(Kind::Send, &shared)?;
        let receive = (shared.dial)(Kind::Receive, &shared)?;
        let sender = PacketSender {
            channel: Arc::new(Mutex::new(Channel {
                stream: send,
                kind: Kind::Send,
                shared: shared.clone(),
            })),
            shared: shared.clone(),
        };
        let receiver = PacketReceiver {
            channel: Channel {
                stream: receive,
                kind: Kind::Receive,
                shared: shared.clone(),
            },
            buffered: Zeroizing::new(Vec::new()),
        };
        // Start only after every transport is ready. Both workers are joined by
        // the lease guard; shutdown interrupts timer waits, reads and handshakes.
        let control = lease.control.take().expect("control channel exists");
        lease
            .workers
            .push(std::thread::spawn(move || maintain_control(control)));
        let send = sender.channel.clone();
        let heartbeat_state = shared.clone();
        lease.workers.push(std::thread::spawn(move || {
            maintain_sender(send, heartbeat_state)
        }));
        Ok(Self {
            lease,
            sender,
            receiver,
            health_events: Some(health_events),
        })
    }
    pub fn assigned_address(&self) -> Ipv4Addr {
        self.lease.shared.address
    }
    pub(crate) fn start_session_renewal(
        &mut self,
        session: &ModernSessionId,
        status: MaintenanceStatus,
    ) -> Result<()> {
        let shared = &self.lease.shared;
        {
            let mut renewal = shared.renewal.lock().unwrap_or_else(|e| e.into_inner());
            if renewal.is_some() || !shared.running() {
                return Err(Error(
                    "VPN renewal already attached or transport stopped".into(),
                ));
            }
            *renewal = Some(status.clone());
        }
        let weak = Arc::downgrade(shared);
        let worker = session_renewal::start(shared.peer, session, status, move || {
            if let Some(shared) = weak.upgrade() {
                // Publish the terminal renewal state before stopping transports;
                // the final portal query then cannot mask it as merely online.
                let _ = shared.events.try_send(());
                shared.shutdown();
            }
        })?;
        self.lease.workers.push(worker);
        Ok(())
    }
    pub fn peer_address(&self) -> std::io::Result<SocketAddr> {
        Ok(self.lease.shared.peer)
    }
    /// Includes sockets created by recovery, not just the original three fds.
    pub fn shutdown_handle(&self) -> PlaneShutdown {
        PlaneShutdown(self.lease.shared.clone())
    }
    pub fn take_health_events(&mut self) -> tokio::sync::mpsc::Receiver<()> {
        self.health_events
            .take()
            .expect("health events already taken")
    }
    pub fn split(self) -> (AddressLease, PacketSender, PacketReceiver) {
        (self.lease, self.sender, self.receiver)
    }
}

pub struct PlaneShutdown(Arc<Shared>);
impl PlaneShutdown {
    pub fn shutdown(&self) {
        self.0.shutdown();
    }
}
impl Drop for PlaneShutdown {
    fn drop(&mut self) {
        self.shutdown();
    }
}

pub struct AddressLease {
    shared: Arc<Shared>,
    control: Option<Channel>,
    workers: Vec<JoinHandle<()>>,
}
impl AddressLease {
    pub fn assigned_address(&self) -> Ipv4Addr {
        self.shared.address
    }
    pub fn transport_is_open(&self) -> bool {
        self.shared.running()
    }
}
impl Drop for AddressLease {
    fn drop(&mut self) {
        self.shared.shutdown();
        for worker in self.workers.drain(..) {
            let _ = worker.join();
        }
    }
}

pub struct PacketSender {
    channel: Arc<Mutex<Channel>>,
    shared: Arc<Shared>,
}
impl PacketSender {
    pub fn send_ipv4(&mut self, packet: &[u8]) -> Result<()> {
        validate_ipv4_packet(packet, Some(self.shared.address))?;
        {
            let mut channel = self
                .channel
                .lock()
                .map_err(|_| Error("VPN send lock poisoned".into()))?;
            channel.write(packet)?;
        }
        let now = Instant::now();
        let mut activity = self
            .shared
            .activity
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        *activity = now;
        let armed_stall = self
            .shared
            .receive_liveness
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .record_real_send(now);
        drop(activity);
        if armed_stall {
            self.shared.wake.notify_all();
        }
        Ok(())
    }
}

pub struct PacketReceiver {
    channel: Channel,
    buffered: Zeroizing<Vec<u8>>,
}
impl PacketReceiver {
    pub fn receive_ipv4(&mut self) -> Result<Zeroizing<Vec<u8>>> {
        loop {
            if let Some(packet) = push_and_extract_ipv4(&mut self.buffered, &[])? {
                self.observe_receive(&packet);
                return Ok(packet);
            }
            // A new transport must never inherit an incomplete IPv4 frame from
            // its predecessor. Read here rather than across Channel::read retries.
            let chunk = match self.channel.stream.read(16 * 1024) {
                Ok(chunk) => chunk,
                Err(error) => {
                    self.buffered.clear();
                    if self.channel.shared.take_receive_refresh() {
                        self.channel.refresh()?;
                    } else {
                        if self.channel.shared.running() {
                            eprintln!("VPN Receive channel read failed: {error}");
                        }
                        self.channel.recover()?;
                    }
                    continue;
                }
            };
            if let Some(packet) = push_and_extract_ipv4(&mut self.buffered, &chunk)? {
                self.observe_receive(&packet);
                return Ok(packet);
            }
        }
    }
    fn observe_receive(&self, packet: &[u8]) {
        let state = &self.channel.shared;
        let reply = is_data_heartbeat_reply(packet, state.address, &state.token);
        let mut live = state
            .receive_liveness
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if reply && !live.heartbeat_supported {
            eprintln!("VPN data heartbeat confirmed");
        }
        live.observe(Instant::now(), reply);
    }
}

/// False is the observed SERVER_RESET response to a command reconnect.
fn negotiate(
    stream: &mut dyn Records,
    kind: Kind,
    command: ModernCommand,
    token: &ModernToken,
    address: Ipv4Addr,
) -> Result<bool> {
    stream.write(
        ModernControlRequest::new(command, token, (kind != Kind::Control).then_some(address))?
            .as_bytes(),
    )?;
    let reply = stream.read(1500)?;
    if kind == Kind::Control {
        if reply.len() >= 4 && reply[..4] == 3_u32.to_le_bytes() {
            return Ok(false);
        }
        if parse_address_reply(&reply)? != address {
            return Err(Error(
                "gateway changed the VPN address during recovery".into(),
            ));
        }
    } else {
        validate_channel_reply(&reply, command)?;
    }
    Ok(true)
}

fn maintain_control(channel: Channel) {
    maintain_control_with_timing(channel, COMMAND_IDLE, ACK_TIMEOUT);
}

fn maintain_control_with_timing(mut channel: Channel, idle: Duration, ack_timeout: Duration) {
    let mut idle_deadline = Instant::now() + idle;
    let mut pending_ack = None;
    let mut confirmed = false;
    let mut buffered = Zeroizing::new(Vec::new());
    while channel.shared.running() {
        let deadline = pending_ack.unwrap_or(idle_deadline);
        let result = (|| -> Result<()> {
            if channel
                .stream
                .wait(deadline.saturating_duration_since(Instant::now()))?
            {
                buffered.extend_from_slice(&channel.stream.read(4096)?);
                // Official server command structure is 40 bytes including its
                // 4-byte marker. Our TLS payload contains the 36-byte body.
                while buffered.len() >= 36 {
                    let command = u32::from_le_bytes(buffered[..4].try_into().unwrap());
                    if command != 15 {
                        return Err(Error(
                            "VPN control event requires session confirmation".into(),
                        ));
                    }
                    buffered.drain(..36);
                    if !confirmed {
                        eprintln!("VPN command heartbeat confirmed");
                        confirmed = true;
                    }
                    pending_ack = None;
                    idle_deadline = Instant::now() + idle;
                }
                if buffered.len() > 4096 {
                    return Err(Error("VPN control reply exceeds limit".into()));
                }
                if pending_ack.is_some_and(|ack| Instant::now() >= ack) {
                    return Err(Error(
                        "VPN command heartbeat acknowledgement timed out".into(),
                    ));
                }
            } else if pending_ack.is_some() {
                return Err(Error(
                    "VPN command heartbeat acknowledgement timed out".into(),
                ));
            } else {
                channel.stream.write(
                    ModernControlRequest::new(
                        ModernCommand::Heartbeat,
                        &channel.shared.token,
                        None,
                    )?
                    .as_bytes(),
                )?;
                pending_ack = Some(Instant::now() + ack_timeout);
            }
            Ok(())
        })();
        if let Err(error) = result {
            if channel.shared.running() {
                eprintln!("VPN Control channel failed: {error}");
            }
            buffered.clear();
            if channel.recover().is_err() {
                break;
            }
            pending_ack = None;
            idle_deadline = Instant::now() + idle;
        }
    }
}

fn maintain_sender(channel: Arc<Mutex<Channel>>, shared: Arc<Shared>) {
    while shared.running() {
        let (action, send_idle) = {
            let activity = shared.activity.lock().unwrap_or_else(|e| e.into_inner());
            if !shared.running() {
                break;
            }
            let now = Instant::now();
            let (action, probe_due, send_idle) = {
                let mut live = shared
                    .receive_liveness
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                let action = live.poll(now);
                let due = live
                    .next_deadline()
                    .map(|deadline| deadline.saturating_duration_since(now));
                (action, due, live.policy.send_idle)
            };
            if let Some(action) = action {
                (Some(action), send_idle)
            } else {
                let send_due = send_idle.saturating_sub(now.saturating_duration_since(*activity));
                let due = probe_due.map_or(send_due, |probe| probe.min(send_due));
                if !due.is_zero() {
                    let _ = shared.wake.wait_timeout(activity, due);
                    continue;
                }
                (None, send_idle)
            }
        };
        if let Some(action) = action {
            match action {
                LivenessAction::HeartbeatTimeout => {
                    shared.fault(Kind::Receive);
                    eprintln!(
                        "VPN data heartbeat acknowledgement timed out; refreshing data channels"
                    );
                }
                LivenessAction::TxStall => {
                    eprintln!(
                        "VPN data plane stalled without inbound traffic; refreshing data channels"
                    );
                }
                LivenessAction::IdleRefresh => {}
            }
            let Ok(mut send_channel) = channel.lock() else {
                shared.shutdown();
                break;
            };
            let already_refreshed_receive = match send_channel.refresh() {
                Ok(recovered) => recovered,
                Err(_) => break,
            };
            drop(send_channel);
            *shared.activity.lock().unwrap_or_else(|e| e.into_inner()) = Instant::now();
            if !already_refreshed_receive {
                shared.request_receive_refresh();
            }
            continue;
        }
        let mut send_channel = match channel.lock() {
            Ok(channel) => channel,
            Err(_) => {
                shared.shutdown();
                break;
            }
        };
        // A real send could have won the lock while we were waiting for it.
        if shared
            .activity
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .elapsed()
            < send_idle
        {
            continue;
        }
        let Some(target) = shared.heartbeat_target() else {
            shared.shutdown();
            break;
        };
        let packet = data_heartbeat(shared.address, target, &shared.token);
        if send_channel.write(&packet).is_err() {
            break;
        }
        drop(send_channel);
        let now = Instant::now();
        *shared.activity.lock().unwrap_or_else(|e| e.into_inner()) = now;
        shared
            .receive_liveness
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .heartbeat_sent(now);
    }
}

fn is_data_heartbeat_reply(packet: &[u8], address: Ipv4Addr, token: &ModernToken) -> bool {
    packet.len() == 76
        && packet[0] == 0x45
        && packet[9] == 1
        && packet[20] == 0
        && packet[21] == 0
        && packet[16..20] == address.octets()
        && packet[24..28] == [0x55, 0x55, 0x44, 0x33]
        && packet[28..46] == *b"SANGFORSCSIPCLIENT"
        && packet[46..62] == token.as_bytes()[32..48]
        && checksum(&packet[..20]) == 0
        && checksum(&packet[20..]) == 0
}

/// Reconstruct the official 76-byte ICMP echo body (without IPCP/local wrapper).
/// svpnservice MakeHeartBeat at 0x100111f10; session identifier stays zeroizing.
fn data_heartbeat(source: Ipv4Addr, gateway: Ipv4Addr, token: &ModernToken) -> Zeroizing<Vec<u8>> {
    let mut packet = Zeroizing::new(vec![0_u8; 76]);
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&76_u16.to_be_bytes());
    packet[4..6].copy_from_slice(&[0xbb, 0xaa]);
    packet[8] = 64;
    packet[9] = 1;
    packet[12..16].copy_from_slice(&source.octets());
    packet[16..20].copy_from_slice(&gateway.octets());
    packet[20] = 8;
    packet[24..26].copy_from_slice(&[0x55, 0x55]);
    packet[26..28].copy_from_slice(&[0x44, 0x33]);
    packet[28..46].copy_from_slice(b"SANGFORSCSIPCLIENT");
    packet[46..62].copy_from_slice(&token.as_bytes()[32..48]);
    packet[62..75].copy_from_slice(b"L3VPNABCDEFGH");
    let icmp = checksum(&packet[20..]);
    packet[22..24].copy_from_slice(&icmp.to_be_bytes());
    let ip = checksum(&packet[..20]);
    packet[10..12].copy_from_slice(&ip.to_be_bytes());
    packet
}
fn checksum(bytes: &[u8]) -> u16 {
    let mut sum: u32 = bytes
        .chunks(2)
        .map(|p| u32::from(p[0]) * 256 + u32::from(*p.get(1).unwrap_or(&0)))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modern::ModernSessionId;
    use std::collections::VecDeque;
    use std::sync::atomic::AtomicUsize;

    fn token() -> ModernToken {
        ModernToken::derive(
            &[7; 16],
            &ModernSessionId::from_bytes(b"0123456789ABCDEF").unwrap(),
        )
        .unwrap()
    }
    fn shared(
        dial: Arc<Dial>,
        delays: Vec<Duration>,
    ) -> (Arc<Shared>, tokio::sync::mpsc::Receiver<()>) {
        shared_with_policy(dial, delays, LivenessPolicy::default(), None)
    }
    fn shared_with_policy(
        dial: Arc<Dial>,
        delays: Vec<Duration>,
        policy: LivenessPolicy,
        heartbeat_target: Option<Ipv4Addr>,
    ) -> (Arc<Shared>, tokio::sync::mpsc::Receiver<()>) {
        let (events, receiver) = tokio::sync::mpsc::channel(4);
        let now = Instant::now();
        (
            Arc::new(Shared {
                stopped: AtomicBool::new(false),
                receive_refresh: AtomicBool::new(false),
                sockets: Mutex::new([None, None, None]),
                wake: Condvar::new(),
                activity: Mutex::new(now),
                receive_liveness: Mutex::new(ReceiveLiveness::new(now, policy)),
                events,
                token: token(),
                address: "192.0.2.8".parse().unwrap(),
                heartbeat_target,
                peer: "198.51.100.9:4430".parse().unwrap(),
                dial,
                retry_delays: delays,
                renewal: Mutex::new(None),
            }),
            receiver,
        )
    }
    struct Script {
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
        fail_write: bool,
        reads: VecDeque<Result<Zeroizing<Vec<u8>>>>,
    }
    impl Records for Script {
        fn write(&mut self, bytes: &[u8]) -> Result<()> {
            if self.fail_write {
                return Err(Error("synthetic broken pipe".into()));
            }
            self.writes.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
        fn read(&mut self, _: usize) -> Result<Zeroizing<Vec<u8>>> {
            self.reads
                .pop_front()
                .unwrap_or_else(|| Err(Error("synthetic EOF".into())))
        }
        fn wait(&self, _: Duration) -> Result<bool> {
            Ok(true)
        }
    }
    fn script(writes: Arc<Mutex<Vec<Vec<u8>>>>) -> Script {
        Script {
            writes,
            fail_write: false,
            reads: VecDeque::new(),
        }
    }

    #[test]
    fn heartbeat_matches_official_icmp_fields_and_checksums() {
        let source = "192.0.2.8".parse().unwrap();
        let gateway = "198.51.100.9".parse().unwrap();
        let packet = data_heartbeat(source, gateway, &token());
        validate_ipv4_packet(&packet, Some(source)).unwrap();
        assert_eq!(&packet[16..20], &gateway.octets());
        assert_eq!(&packet[24..28], &[0x55, 0x55, 0x44, 0x33]);
        assert_eq!(
            &packet[28..],
            b"SANGFORSCSIPCLIENT0123456789ABCDEFL3VPNABCDEFGH\0"
        );
        assert_eq!(checksum(&packet[..20]), 0);
        assert_eq!(checksum(&packet[20..]), 0);
    }

    fn renewal_plane(peer: SocketAddr) -> (EasyConnectDataPlane, Arc<Shared>) {
        let (mut state, health_events) =
            shared(Arc::new(|_, _| panic!("no data recovery expected")), vec![]);
        Arc::get_mut(&mut state).unwrap().peer = peer;
        let channel = |kind| Channel {
            stream: Box::new(script(Default::default())),
            kind,
            shared: state.clone(),
        };
        let plane = EasyConnectDataPlane {
            lease: AddressLease {
                shared: state.clone(),
                control: None,
                workers: Vec::new(),
            },
            sender: PacketSender {
                channel: Arc::new(Mutex::new(channel(Kind::Send))),
                shared: state.clone(),
            },
            receiver: PacketReceiver {
                channel: channel(Kind::Receive),
                buffered: Zeroizing::new(Vec::new()),
            },
            health_events: Some(health_events),
        };
        (plane, state)
    }

    #[test]
    fn dropping_plane_lease_cancels_and_joins_renewal_during_handshake() {
        use std::io::Read;
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (mut plane, state) = renewal_plane(listener.local_addr().unwrap());
        let renewal = MaintenanceStatus::default();
        plane
            .start_session_renewal(
                &ModernSessionId::from_bytes(b"0123456789abcdef").unwrap(),
                renewal.clone(),
            )
            .unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        let mut hello = [0; 82];
        server.read_exact(&mut hello).unwrap();
        let start = Instant::now();
        drop(plane);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
        assert!(!state.running());
        assert_eq!(renewal.termination(), None);
    }

    #[test]
    fn terminal_renewal_notifies_monitor_and_closes_all_data_channels() {
        use crate::session_renewal::Termination;
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let (mut plane, state) = renewal_plane(listener.local_addr().unwrap());
        let mut peers = Vec::new();
        for kind in [Kind::Control, Kind::Send, Kind::Receive] {
            let socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (peer, _) = listener.accept().unwrap();
            peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            state.register(kind, &socket).unwrap();
            peers.push(peer);
        }
        let renewal = MaintenanceStatus::default();
        plane
            .start_session_renewal(
                &ModernSessionId::from_bytes(b"0123456789abcdef").unwrap(),
                renewal.clone(),
            )
            .unwrap();
        let (mut server, _) = listener.accept().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        server.read_exact(&mut [0; 82]).unwrap();
        let mut flight = [0; 122];
        flight[..9].copy_from_slice(&[22, 3, 1, 0, 74, 2, 0, 0, 70]);
        flight[79..85].copy_from_slice(&[20, 3, 1, 0, 1, 1]);
        flight[85..90].copy_from_slice(&[22, 3, 1, 0, 32]);
        server.write_all(&flight).unwrap();
        server.read_exact(&mut [0; 43 + 28]).unwrap();
        let mut reply = [0; 60];
        reply[..4].copy_from_slice(b"ACKQ");
        reply[4..8].copy_from_slice(&3_u32.to_be_bytes());
        server.write_all(&reply).unwrap();
        // EOF also bounds the wait: a stuck callback fails rather than hanging.
        for peer in &mut peers {
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        }
        plane.lease.workers.pop().unwrap().join().unwrap();
        assert!(!plane.lease.transport_is_open());
        assert_eq!(renewal.termination(), Some(Termination::ServerTimeout));
        assert_eq!(plane.take_health_events().try_recv(), Ok(()));
    }

    #[test]
    fn send_failure_recovers_same_channel_without_reauthenticating() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let recovered = writes.clone();
        let attempts = Arc::new(AtomicUsize::new(0));
        let count = attempts.clone();
        let (state, mut events) = shared(
            Arc::new(move |kind, state| {
                assert_eq!(kind, Kind::Send);
                assert_eq!(state.address, "192.0.2.8".parse::<Ipv4Addr>().unwrap());
                assert_eq!(&state.token.as_bytes()[32..], b"0123456789ABCDEF");
                if count.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(Error("synthetic setup failure".into()));
                }
                Ok(Box::new(script(recovered.clone())))
            }),
            vec![Duration::ZERO; 3],
        );
        let mut initial = script(writes.clone());
        initial.fail_write = true;
        let mut channel = Channel {
            kind: Kind::Send,
            stream: Box::new(initial),
            shared: state.clone(),
        };
        channel.write(b"retained packet").unwrap();
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert_eq!(*writes.lock().unwrap(), vec![b"retained packet".to_vec()]);
        assert!(events.try_recv().is_ok());
        assert!(events.try_recv().is_err());
        assert!(state.running());
    }

    #[test]
    fn recovery_exhaustion_stops_all_workers() {
        let attempts = Arc::new(AtomicUsize::new(0));
        let count = attempts.clone();
        let (state, _) = shared(
            Arc::new(move |_, _| {
                count.fetch_add(1, Ordering::SeqCst);
                Err(Error("unavailable".into()))
            }),
            vec![Duration::ZERO; 3],
        );
        let mut channel = Channel {
            stream: Box::new(script(Default::default())),
            kind: Kind::Receive,
            shared: state.clone(),
        };
        assert!(channel.recover().is_err());
        assert!(!state.running());
        assert_eq!(attempts.load(Ordering::SeqCst), 3);
    }

    #[test]
    fn cancellation_interrupts_backoff_and_never_dials() {
        let (state, _) = shared(
            Arc::new(|_, _| panic!("shutdown must not dial")),
            vec![Duration::from_secs(3600)],
        );
        let worker_state = state.clone();
        let (ready, wait) = std::sync::mpsc::channel();
        let worker = std::thread::spawn(move || {
            let mut channel = Channel {
                stream: Box::new(script(Default::default())),
                kind: Kind::Send,
                shared: worker_state,
            };
            ready.send(()).unwrap();
            channel.recover()
        });
        wait.recv().unwrap();
        state.shutdown();
        assert!(worker.join().unwrap().is_err());
    }

    #[test]
    fn shutdown_interrupts_replacement_socket_and_rejects_later_registration() {
        use std::io::Read;
        let (state, _) = shared(Arc::new(|_, _| panic!("not used")), vec![]);
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let original = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        original
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let (_peer, _) = listener.accept().unwrap();
        state.register(Kind::Receive, &original).unwrap();
        let mut replacement = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        replacement
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        let (_peer2, _) = listener.accept().unwrap();
        state.register(Kind::Receive, &replacement).unwrap();
        state.shutdown();
        let mut original = original;
        for socket in [&mut original, &mut replacement] {
            // Platforms may report EOF or an I/O error after local shutdown.
            // A timeout would mean shutdown failed to interrupt the read.
            match socket.read(&mut [0]) {
                Ok(bytes) => assert_eq!(bytes, 0),
                Err(error) => assert!(!matches!(
                    error.kind(),
                    std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
                )),
            }
        }
        assert!(state.register(Kind::Receive, &replacement).is_err());
    }

    #[test]
    fn reconnect_drops_partial_packet_from_previous_transport() {
        let packet = data_heartbeat(
            "192.0.2.8".parse().unwrap(),
            "198.51.100.9".parse().unwrap(),
            &token(),
        );
        let recovered_packet = packet.clone();
        let (state, _) = shared(
            Arc::new(move |kind, _| {
                assert_eq!(kind, Kind::Receive);
                Ok(Box::new(Script {
                    writes: Default::default(),
                    fail_write: false,
                    reads: VecDeque::from([Ok(recovered_packet.clone())]),
                }))
            }),
            vec![Duration::ZERO],
        );
        let mut receiver = PacketReceiver {
            channel: Channel {
                shared: state,
                kind: Kind::Receive,
                stream: Box::new(Script {
                    writes: Default::default(),
                    fail_write: false,
                    reads: VecDeque::from([
                        Ok(Zeroizing::new(packet[..7].to_vec())),
                        Err(Error("EOF midway through IPv4".into())),
                    ]),
                }),
            },
            buffered: Zeroizing::new(Vec::new()),
        };
        assert_eq!(receiver.receive_ipv4().unwrap(), packet);
    }
    struct ControlScript {
        reads: VecDeque<Zeroizing<Vec<u8>>>,
        ready: Mutex<VecDeque<bool>>,
        writes: Arc<Mutex<Vec<Vec<u8>>>>,
    }
    impl Records for ControlScript {
        fn write(&mut self, bytes: &[u8]) -> Result<()> {
            self.writes.lock().unwrap().push(bytes.to_vec());
            Ok(())
        }
        fn read(&mut self, _: usize) -> Result<Zeroizing<Vec<u8>>> {
            Ok(self.reads.pop_front().expect("only read when ready"))
        }
        fn wait(&self, _: Duration) -> Result<bool> {
            Ok(self.ready.lock().unwrap().pop_front().unwrap_or(false))
        }
    }

    #[test]
    fn command_heartbeat_accepts_fragmented_ack_and_missing_ack_triggers_recovery() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let attempts = Arc::new(AtomicUsize::new(0));
        let count = attempts.clone();
        let (state, mut events) = shared(
            Arc::new(move |kind, _| {
                assert_eq!(kind, Kind::Control);
                count.fetch_add(1, Ordering::SeqCst);
                Err(Error("recovery intentionally unavailable".into()))
            }),
            vec![Duration::ZERO],
        );
        let expected =
            ModernControlRequest::new(ModernCommand::Heartbeat, &state.token, None).unwrap();
        let mut ack = vec![0_u8; 36];
        ack[..4].copy_from_slice(&15_u32.to_le_bytes());
        let fragments = [&ack[..1], &ack[1..3], &ack[3..8], &ack[8..]];
        let stream = ControlScript {
            reads: fragments
                .into_iter()
                .map(|x| Zeroizing::new(x.to_vec()))
                .collect(),
            ready: Mutex::new(VecDeque::from([
                false, true, true, true, true, false, false,
            ])),
            writes: writes.clone(),
        };
        maintain_control_with_timing(
            Channel {
                stream: Box::new(stream),
                kind: Kind::Control,
                shared: state.clone(),
            },
            Duration::ZERO,
            Duration::from_secs(1),
        );
        assert_eq!(
            *writes.lock().unwrap(),
            vec![expected.as_bytes().to_vec(); 2]
        );
        assert_eq!(attempts.load(Ordering::SeqCst), 1);
        assert!(events.try_recv().is_ok());
        assert!(!state.running());
    }

    #[test]
    fn server_reset_notifies_session_monitor_before_recovery() {
        let (state, mut events) =
            shared(Arc::new(|_, _| Err(Error("server reset".into()))), vec![]);
        let mut reset = vec![0_u8; 36];
        reset[..4].copy_from_slice(&3_u32.to_le_bytes());
        let stream = ControlScript {
            reads: VecDeque::from([Zeroizing::new(reset)]),
            ready: Mutex::new(VecDeque::from([true])),
            writes: Default::default(),
        };
        maintain_control_with_timing(
            Channel {
                stream: Box::new(stream),
                kind: Kind::Control,
                shared: state.clone(),
            },
            Duration::ZERO,
            Duration::from_secs(1),
        );
        assert!(events.try_recv().is_ok());
        assert!(!state.running());
    }
    #[test]
    fn reconnect_handshake_preserves_authentication_and_rejects_address_changes() {
        let writes = Arc::new(Mutex::new(Vec::new()));
        let token = token();
        let address = "192.0.2.8".parse().unwrap();
        let mut reply = vec![0_u8; 36];
        reply[4..8].copy_from_slice(&Ipv4Addr::new(192, 0, 2, 8).octets());
        let mut reset = vec![0_u8; 36];
        reset[..4].copy_from_slice(&3_u32.to_le_bytes());
        let mut wrong = reply.clone();
        wrong[7] = 9;
        let mut stream = Script {
            writes: writes.clone(),
            fail_write: false,
            reads: VecDeque::from([
                Ok(Zeroizing::new(reset)),
                Ok(Zeroizing::new(reply)),
                Ok(Zeroizing::new(wrong)),
            ]),
        };
        assert!(
            !negotiate(
                &mut stream,
                Kind::Control,
                ModernCommand::Reconnect,
                &token,
                address
            )
            .unwrap()
        );
        assert!(
            negotiate(
                &mut stream,
                Kind::Control,
                ModernCommand::RequestAddress,
                &token,
                address
            )
            .unwrap()
        );
        assert!(
            negotiate(
                &mut stream,
                Kind::Control,
                ModernCommand::Reconnect,
                &token,
                address
            )
            .is_err()
        );
        let writes = writes.lock().unwrap();
        assert_eq!(&writes[0][..4], &1_u32.to_le_bytes());
        assert_eq!(&writes[1][..4], &0_u32.to_le_bytes());
        for bytes in writes.iter() {
            assert_eq!(&bytes[4..52], token.as_bytes());
            assert_eq!(&bytes[60..64], &[0xff; 4]);
        }
    }
    #[test]
    fn data_probe_timeout_requires_confirmed_support_and_clears_on_any_receive() {
        let now = Instant::now();
        let mut live = ReceiveLiveness::new(now, LivenessPolicy::default());
        live.heartbeat_sent(now);
        assert_eq!(live.poll(now + Duration::from_secs(64)), None);
        // Without confirmed heartbeat echoes, idle silence refreshes at RECEIVE_IDLE_REFRESH.
        assert_eq!(
            live.poll(now + RECEIVE_IDLE_REFRESH),
            Some(LivenessAction::IdleRefresh)
        );
        // Once heartbeat echoes are confirmed, IdleRefresh yields to HeartbeatTimeout.
        let t1 = now + Duration::from_secs(70);
        live.observe(t1, true);
        live.heartbeat_sent(t1);
        // A subsequent send must not extend the original outstanding deadline.
        live.heartbeat_sent(t1 + Duration::from_secs(31));
        assert_eq!(live.poll(t1 + Duration::from_secs(94)), None);
        assert_eq!(
            live.poll(t1 + DATA_ACK_TIMEOUT),
            Some(LivenessAction::HeartbeatTimeout)
        );
        assert_eq!(live.poll(t1 + DATA_ACK_TIMEOUT), None);
        live.heartbeat_sent(t1 + DATA_ACK_TIMEOUT);
        live.observe(t1 + DATA_ACK_TIMEOUT + Duration::from_secs(1), false);
        assert_eq!(live.poll(t1 + DATA_ACK_TIMEOUT * 2), None);
    }

    #[test]
    fn active_tx_without_rx_triggers_stall_recovery_and_respects_cooldown() {
        let now = Instant::now();
        let mut live = ReceiveLiveness::new(now, LivenessPolicy::default());
        // Single stray outbound packet does not arm stall recovery.
        assert!(!live.record_real_send(now));
        assert_eq!(live.poll(now + TX_STALL_TIMEOUT), None);
        // Second unanswered outbound packet arms the stall timer anchored at the first send.
        assert!(live.record_real_send(now + Duration::from_secs(1)));
        // Third send does not re-notify or push out the original deadline.
        assert!(!live.record_real_send(now + Duration::from_secs(3)));
        assert_eq!(live.poll(now + Duration::from_secs(11)), None);
        assert_eq!(
            live.poll(now + TX_STALL_TIMEOUT),
            Some(LivenessAction::TxStall)
        );
        // During cooldown (30s), further sends to a dead host do not re-arm stall recovery.
        let t_stall = now + TX_STALL_TIMEOUT;
        assert!(!live.record_real_send(t_stall + Duration::from_secs(1)));
        assert!(!live.record_real_send(t_stall + Duration::from_secs(2)));
        assert_eq!(live.poll(t_stall + Duration::from_secs(20)), None);
        // After cooldown expires, new unanswered sends arm again and double the next cooldown.
        let t_after = t_stall + TX_STALL_COOLDOWN;
        assert!(!live.record_real_send(t_after));
        assert!(live.record_real_send(t_after + Duration::from_secs(1)));
        assert_eq!(
            live.poll(t_after + TX_STALL_TIMEOUT),
            Some(LivenessAction::TxStall)
        );
        let t_stall2 = t_after + TX_STALL_TIMEOUT;
        assert!(!live.record_real_send(t_stall2 + Duration::from_secs(59)));
        // Receiving any valid packet immediately clears both pending stall and cooldown.
        live.observe(t_stall2 + Duration::from_secs(5), false);
        assert!(!live.record_real_send(t_stall2 + Duration::from_secs(6)));
        assert!(live.record_real_send(t_stall2 + Duration::from_secs(7)));
    }

    #[test]
    fn send_recovery_invalidates_receive_and_refreshes_without_extra_fault() {
        use std::io::Read;
        let receive_dials = Arc::new(AtomicUsize::new(0));
        let receive_dials_clone = receive_dials.clone();
        let reply_packet = data_heartbeat(
            "198.51.100.9".parse().unwrap(),
            "192.0.2.8".parse().unwrap(),
            &token(),
        );
        let reply_clone = reply_packet.clone();
        let (state, mut events) = shared(
            Arc::new(move |kind, _| match kind {
                Kind::Send => Ok(Box::new(script(Default::default()))),
                Kind::Receive => {
                    receive_dials_clone.fetch_add(1, Ordering::SeqCst);
                    Ok(Box::new(Script {
                        writes: Default::default(),
                        fail_write: false,
                        reads: VecDeque::from([Ok(reply_clone.clone())]),
                    }))
                }
                Kind::Control => panic!("unexpected control dial"),
            }),
            vec![Duration::from_secs(3600)],
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let receive_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut peer, _) = listener.accept().unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        state.register(Kind::Receive, &receive_socket).unwrap();

        // Simulate Send channel failure recovering, then verify Receive refreshes immediately.
        let (send_state, mut send_events) = shared(state.dial.clone(), vec![Duration::ZERO]);
        send_state.register(Kind::Receive, &receive_socket).unwrap();
        let mut send_state_channel = Channel {
            kind: Kind::Send,
            stream: Box::new(Script {
                writes: Default::default(),
                fail_write: true,
                reads: VecDeque::new(),
            }),
            shared: send_state.clone(),
        };
        send_state_channel.write(b"outbound packet").unwrap();
        // Send recovery must have shut down the old Receive socket and flagged immediate refresh.
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        assert!(send_events.try_recv().is_ok());
        assert!(send_events.try_recv().is_err());
        assert!(send_state.take_receive_refresh());

        // On a state with a 1-hour retry backoff, proactive Receive refresh must still complete immediately.
        state.request_receive_refresh();
        let mut receiver = PacketReceiver {
            channel: Channel {
                kind: Kind::Receive,
                stream: Box::new(Script {
                    writes: Default::default(),
                    fail_write: false,
                    reads: VecDeque::from([Err(Error(
                        "EOF from invalidated receive socket".into(),
                    ))]),
                }),
                shared: state.clone(),
            },
            buffered: Zeroizing::new(Vec::new()),
        };
        let started = Instant::now();
        assert_eq!(receiver.receive_ipv4().unwrap(), reply_packet);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(receive_dials.load(Ordering::SeqCst), 1);
        // No additional portal fault was emitted by the proactive Receive refresh.
        assert!(events.try_recv().is_err());
    }

    #[test]
    fn tx_stall_refreshes_send_and_unblocks_blackholed_receive_channel() {
        use std::io::Read;
        let policy = LivenessPolicy {
            send_idle: Duration::from_secs(60),
            data_ack_timeout: Duration::from_secs(60),
            receive_idle_refresh: Duration::from_secs(60),
            tx_stall_timeout: Duration::from_millis(40),
            tx_stall_min_packets: 2,
            tx_stall_cooldown: Duration::from_secs(30),
            tx_stall_max_cooldown: Duration::from_secs(60),
        };
        let send_dials = Arc::new(AtomicUsize::new(0));
        let send_dials_clone = send_dials.clone();
        let (state, mut events) = shared_with_policy(
            Arc::new(move |kind, _| {
                assert_eq!(kind, Kind::Send);
                send_dials_clone.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(script(Default::default())))
            }),
            vec![Duration::ZERO],
            policy,
            Some("14.15.14.1".parse().unwrap()),
        );
        assert_eq!(
            state.heartbeat_target(),
            Some("14.15.14.1".parse().unwrap())
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let receive_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receive_peer, _) = listener.accept().unwrap();
        receive_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        state.register(Kind::Receive, &receive_socket).unwrap();

        let send_channel = Arc::new(Mutex::new(Channel {
            kind: Kind::Send,
            stream: Box::new(script(Default::default())),
            shared: state.clone(),
        }));
        let mut sender = PacketSender {
            channel: send_channel.clone(),
            shared: state.clone(),
        };
        let worker_state = state.clone();
        let worker = std::thread::spawn(move || maintain_sender(send_channel, worker_state));

        // Continuously send valid IPv4 packets while zero inbound packets arrive.
        let packet = data_heartbeat(
            "192.0.2.8".parse().unwrap(),
            "192.168.10.2".parse().unwrap(),
            &token(),
        );
        sender.send_ipv4(&packet).unwrap();
        sender.send_ipv4(&packet).unwrap();

        // Stall detector must wake maintain_sender, refresh Send, and shut down Receive.
        assert_eq!(receive_peer.read(&mut [0]).unwrap(), 0);
        assert_eq!(send_dials.load(Ordering::SeqCst), 1);
        assert!(state.take_receive_refresh());
        // Successful proactive refresh must not trigger spurious portal queries.
        assert!(events.try_recv().is_err());

        state.shutdown();
        worker.join().unwrap();
    }

    #[test]
    fn idle_silence_refreshes_non_echoing_data_channels_without_portal_fault() {
        use std::io::Read;
        let policy = LivenessPolicy {
            send_idle: Duration::from_secs(60),
            data_ack_timeout: Duration::from_secs(60),
            receive_idle_refresh: Duration::from_millis(35),
            tx_stall_timeout: Duration::from_secs(60),
            tx_stall_min_packets: 2,
            tx_stall_cooldown: Duration::from_secs(30),
            tx_stall_max_cooldown: Duration::from_secs(60),
        };
        let send_dials = Arc::new(AtomicUsize::new(0));
        let send_dials_clone = send_dials.clone();
        let (state, mut events) = shared_with_policy(
            Arc::new(move |kind, _| {
                assert_eq!(kind, Kind::Send);
                send_dials_clone.fetch_add(1, Ordering::SeqCst);
                Ok(Box::new(script(Default::default())))
            }),
            vec![Duration::ZERO],
            policy,
            None,
        );
        assert_eq!(
            state.heartbeat_target(),
            Some("198.51.100.9".parse().unwrap())
        );

        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let receive_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receive_peer, _) = listener.accept().unwrap();
        receive_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        state.register(Kind::Receive, &receive_socket).unwrap();

        let send_channel = Arc::new(Mutex::new(Channel {
            kind: Kind::Send,
            stream: Box::new(script(Default::default())),
            shared: state.clone(),
        }));
        let worker_state = state.clone();
        let worker = std::thread::spawn(move || maintain_sender(send_channel, worker_state));

        assert_eq!(receive_peer.read(&mut [0]).unwrap(), 0);
        assert!(send_dials.load(Ordering::SeqCst) >= 1);
        assert!(state.take_receive_refresh());
        assert!(events.try_recv().is_err());

        state.shutdown();
        worker.join().unwrap();
    }

    #[test]
    fn failed_proactive_refresh_falls_back_to_fault_recovery() {
        use std::io::Read;
        let attempts = Arc::new(AtomicUsize::new(0));
        let attempts_clone = attempts.clone();
        let (state, mut events) = shared(
            Arc::new(move |kind, _| {
                assert_eq!(kind, Kind::Send);
                if attempts_clone.fetch_add(1, Ordering::SeqCst) == 0 {
                    return Err(Error("direct refresh failed".into()));
                }
                Ok(Box::new(script(Default::default())))
            }),
            vec![Duration::ZERO; 3],
        );
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let receive_socket = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (mut receive_peer, _) = listener.accept().unwrap();
        receive_peer
            .set_read_timeout(Some(Duration::from_secs(2)))
            .unwrap();
        state.register(Kind::Receive, &receive_socket).unwrap();

        let mut channel = Channel {
            kind: Kind::Send,
            stream: Box::new(script(Default::default())),
            shared: state.clone(),
        };
        // Direct refresh fails, triggering recover() which reports a fault and invalidates Receive.
        assert!(channel.refresh().unwrap());
        assert_eq!(attempts.load(Ordering::SeqCst), 2);
        assert!(events.try_recv().is_ok());
        assert_eq!(receive_peer.read(&mut [0]).unwrap(), 0);
        assert!(state.take_receive_refresh());
    }

    #[test]
    fn data_ack_requires_correct_session_and_valid_checksums() {
        let address = "192.0.2.8".parse().unwrap();
        let peer = "198.51.100.9".parse().unwrap();
        let token = token();
        let mut ack = data_heartbeat(peer, address, &token);
        ack[20] = 0;
        ack[22..24].fill(0);
        let sum = checksum(&ack[20..]);
        ack[22..24].copy_from_slice(&sum.to_be_bytes());
        assert!(is_data_heartbeat_reply(&ack, address, &token));
        ack[46] ^= 1;
        assert!(!is_data_heartbeat_reply(&ack, address, &token));
    }
}
