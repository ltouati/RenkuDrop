// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{
    AnnouncementDto, LOCALSEND_MULTICAST_ADDR, LOCALSEND_PROTOCOL_VERSION, PeerDevice,
    is_valid_sha256_hex, now_epoch_secs, sanitize_alias, sanitize_display_text_capped,
};
use crate::protocol::{PeerTimeouts, register_with_peer, register_with_peer_https};
use crate::tls::TlsIdentity;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

const LAN_SCAN_WORKERS: usize = 16;
const LAN_SCAN_CONNECT_TIMEOUT: Duration = Duration::from_millis(450);
const LAN_SCAN_IO_TIMEOUT: Duration = Duration::from_millis(2500);
const LAN_SCAN_INTERVAL: Duration = Duration::from_secs(45);
const MAX_TRACKED_REPLY_PEERS: usize = 64;
const MULTICAST_REPLY_COOLDOWN: Duration = Duration::from_secs(2);
const GLOBAL_MULTICAST_REPLY_INTERVAL: Duration = Duration::from_secs(2);
const GLOBAL_REGISTER_REPLY_INTERVAL: Duration = Duration::from_millis(200);
const CLOUD_METADATA_IP: Ipv4Addr = Ipv4Addr::new(169, 254, 169, 254);

#[derive(Debug, Clone)]
pub enum DiscoveryCmd {
    AnnounceNow,
    UpdateAlias(String),
    Stop,
}

#[derive(Debug, Clone)]
pub struct DiscoveryConfig {
    pub alias: String,
    pub fingerprint: String,
    pub identity: Option<Arc<TlsIdentity>>,
    pub multicast_port: u16,
    pub server_port: u16,
    pub protocol: String,
}

pub struct DiscoveryHandle {
    cmd_tx: mpsc::Sender<DiscoveryCmd>,
    stop: Arc<AtomicBool>,
}

impl DiscoveryHandle {
    pub fn announce_now(&self) {
        let _ = self.cmd_tx.send(DiscoveryCmd::AnnounceNow);
    }

    pub fn update_alias(&self, alias: String) {
        let _ = self.cmd_tx.send(DiscoveryCmd::UpdateAlias(alias));
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
        let _ = self.cmd_tx.send(DiscoveryCmd::Stop);
    }
}

impl Drop for DiscoveryHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Returns `true` only for RFC 1918 private or RFC 3927 link-local IPv4 addresses,
/// explicitly excluding cloud instance metadata (`169.254.169.254`), loopback,
/// unspecified, multicast, broadcast, and public routable IPs.
pub fn is_lan_ipv4(ip: Ipv4Addr) -> bool {
    if ip == CLOUD_METADATA_IP {
        return false;
    }
    ip.is_private() || ip.is_link_local()
}

/// Returns `true` if `candidate` shares the same `/24` prefix as `local_ip`.
pub fn is_same_slash24(candidate: Ipv4Addr, local_ip: Ipv4Addr) -> bool {
    let a = candidate.octets();
    let b = local_ip.octets();
    a[0] == b[0] && a[1] == b[1] && a[2] == b[2]
}

/// Best-effort detection of the primary outbound LAN IPv4 address without sending packets.
pub fn detect_local_ipv4_addr() -> Option<Ipv4Addr> {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(SocketAddr::V4(v4)) = sock.local_addr()
        && !v4.ip().is_loopback()
        && !v4.ip().is_unspecified()
    {
        return Some(*v4.ip());
    }
    None
}

/// Best-effort detection of the primary outbound LAN IPv4 address as a display string.
pub fn detect_local_ipv4() -> String {
    detect_local_ipv4_addr()
        .map(|ip| ip.to_string())
        .unwrap_or_else(|| "127.0.0.1".to_string())
}

/// Generate the 253 peer host addresses in the local `/24` subnet (excluding `.0`, `.255`,
/// `169.254.169.254`, and `local_ip` itself). Returns empty for loopback or non-LAN IPs.
pub fn subnet_scan_targets(local_ip: Ipv4Addr) -> Vec<Ipv4Addr> {
    if !is_lan_ipv4(local_ip) {
        return Vec::new();
    }
    let [a, b, c, self_octet] = local_ip.octets();
    let mut out = Vec::with_capacity(253);
    for host in 1u8..=254u8 {
        if host == self_octet {
            continue;
        }
        let ip = Ipv4Addr::new(a, b, c, host);
        if ip != CLOUD_METADATA_IP {
            out.push(ip);
        }
    }
    out
}

/// Scan a bounded list of IPv4 targets on `port` using HTTPS-only LocalSend v2
/// `POST /api/localsend/v2/register` so both RenkuDrop and remote LocalSend peers
/// discover each other even when UDP multicast `224.0.0.167` is dropped on Wi-Fi.
pub fn scan_targets_with_register(
    targets: Vec<Ipv4Addr>,
    port: u16,
    client_identity: Option<Arc<TlsIdentity>>,
    local_announcement: AnnouncementDto,
    peer_tx: mpsc::SyncSender<PeerDevice>,
    stop_flag: Arc<AtomicBool>,
    timeouts: PeerTimeouts,
) {
    if targets.is_empty() || port == 0 {
        return;
    }
    let workers = LAN_SCAN_WORKERS.min(targets.len());
    let targets = Arc::new(targets);
    let cursor = Arc::new(AtomicUsize::new(0));
    let ann = Arc::new(local_announcement);

    std::thread::scope(|scope| {
        for _ in 0..workers {
            let targets = Arc::clone(&targets);
            let cursor = Arc::clone(&cursor);
            let ann = Arc::clone(&ann);
            let ident = client_identity.as_ref().map(Arc::clone);
            let peer_tx = peer_tx.clone();
            let stop_flag = Arc::clone(&stop_flag);
            let _ = std::thread::Builder::new()
                .name("renku-drop-scan-worker".to_string())
                .spawn_scoped(scope, move || {
                    loop {
                        if stop_flag.load(Ordering::Relaxed) {
                            break;
                        }
                        let idx = cursor.fetch_add(1, Ordering::Relaxed);
                        let Some(&ip) = targets.get(idx) else {
                            break;
                        };
                        let ip_str = ip.to_string();
                        if let Ok(peer) = register_with_peer_https(
                            &ip_str,
                            port,
                            ident.as_deref(),
                            &ann,
                            timeouts.connect,
                            timeouts.io,
                        ) && !stop_flag.load(Ordering::Relaxed)
                        {
                            let _ = peer_tx.try_send(peer);
                        }
                    }
                });
        }
    });
}

struct ScanFlagGuard {
    flag: Arc<AtomicBool>,
}

impl Drop for ScanFlagGuard {
    fn drop(&mut self) {
        self.flag.store(false, Ordering::Release);
    }
}

/// Returns `true` if a new `/24` scan was launched, `false` if skipped/coalesced.
fn spawn_lan_scan_if_idle(
    scan_running: &Arc<AtomicBool>,
    stop_flag: &Arc<AtomicBool>,
    port: u16,
    client_identity: Option<Arc<TlsIdentity>>,
    local_announcement: AnnouncementDto,
    peer_tx: &mpsc::SyncSender<PeerDevice>,
) -> bool {
    if stop_flag.load(Ordering::Relaxed) {
        return false;
    }
    let Some(local_ip) = detect_local_ipv4_addr() else {
        return false;
    };
    let targets = subnet_scan_targets(local_ip);
    if targets.is_empty() {
        return false;
    }
    if scan_running
        .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return false;
    }
    let flag = Arc::clone(scan_running);
    let stop = Arc::clone(stop_flag);
    let tx = peer_tx.clone();
    let spawn_res = std::thread::Builder::new()
        .name("renku-drop-lan-scan".to_string())
        .spawn(move || {
            let _guard = ScanFlagGuard { flag };
            scan_targets_with_register(
                targets,
                port,
                client_identity,
                local_announcement,
                tx,
                stop,
                PeerTimeouts {
                    connect: LAN_SCAN_CONNECT_TIMEOUT,
                    io: LAN_SCAN_IO_TIMEOUT,
                },
            );
        });
    if spawn_res.is_err() {
        scan_running.store(false, Ordering::Release);
        return false;
    }
    true
}

pub fn build_announcement(
    alias: &str,
    fingerprint: &str,
    server_port: u16,
    protocol: &str,
    announce: bool,
) -> AnnouncementDto {
    AnnouncementDto {
        alias: alias.to_string(),
        version: LOCALSEND_PROTOCOL_VERSION.to_string(),
        device_model: Some("RenkuOS".to_string()),
        device_type: Some("desktop".to_string()),
        fingerprint: fingerprint.to_string(),
        port: server_port,
        protocol: protocol.to_string(),
        download: false,
        announce,
    }
}

pub fn parse_announcement_packet(
    bytes: &[u8],
    src_ip: String,
    own_fingerprint: &str,
) -> Option<(PeerDevice, bool)> {
    if bytes.len() > 4096 {
        return None;
    }
    let dto: AnnouncementDto = serde_json::from_slice(bytes).ok()?;
    let fp = sanitize_display_text_capped(&dto.fingerprint, 128);
    if fp.is_empty() || fp.eq_ignore_ascii_case(own_fingerprint) || dto.port == 0 {
        return None;
    }
    let alias = sanitize_alias(&dto.alias);
    let peer = PeerDevice {
        alias: if alias.is_empty() {
            src_ip.clone()
        } else {
            alias
        },
        version: sanitize_display_text_capped(&dto.version, 16),
        device_model: dto
            .device_model
            .as_deref()
            .map(|s| sanitize_display_text_capped(s, 64))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Device".to_string()),
        device_type: dto
            .device_type
            .as_deref()
            .map(|s| sanitize_display_text_capped(s, 24))
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "desktop".to_string()),
        fingerprint: fp,
        ip: src_ip,
        port: dto.port,
        protocol: if dto.protocol.eq_ignore_ascii_case("http") {
            "http".to_string()
        } else {
            "https".to_string()
        },
        last_seen_epoch: now_epoch_secs(),
    };
    Some((peer, dto.announce))
}

fn ensure_multicast_membership(
    sock: &UdpSocket,
    multicast_ip: &Ipv4Addr,
    joined_iface: &mut Option<Ipv4Addr>,
) {
    let desired = detect_local_ipv4_addr()
        .filter(|&ip| is_lan_ipv4(ip))
        .unwrap_or(Ipv4Addr::UNSPECIFIED);
    if *joined_iface == Some(desired) {
        return;
    }
    if let Some(prev) = *joined_iface {
        let _ = sock.leave_multicast_v4(multicast_ip, &prev);
    }
    if sock.join_multicast_v4(multicast_ip, &desired).is_ok() {
        *joined_iface = Some(desired);
    } else if desired != Ipv4Addr::UNSPECIFIED
        && sock
            .join_multicast_v4(multicast_ip, &Ipv4Addr::UNSPECIFIED)
            .is_ok()
    {
        *joined_iface = Some(Ipv4Addr::UNSPECIFIED);
    }
}

struct RegisterReplyJob {
    ip: Ipv4Addr,
    port: u16,
    expected_fp: Option<String>,
    announcement: AnnouncementDto,
}

pub fn start_discovery(
    config: DiscoveryConfig,
    peer_tx: mpsc::SyncSender<PeerDevice>,
) -> DiscoveryHandle {
    let (cmd_tx, cmd_rx) = mpsc::channel::<DiscoveryCmd>();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = Arc::clone(&stop);

    let _ = std::thread::Builder::new()
        .name("renku-drop-discovery".to_string())
        .spawn(move || {
            let multicast_ip: Ipv4Addr = LOCALSEND_MULTICAST_ADDR
                .parse()
                .unwrap_or(Ipv4Addr::new(224, 0, 0, 167));
            let multicast_dest = SocketAddrV4::new(multicast_ip, config.multicast_port);

            let sock =
                UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, config.multicast_port))
                    .or_else(|_| UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)))
                    .ok();

            let mut joined_iface: Option<Ipv4Addr> = None;
            if let Some(ref s) = sock {
                ensure_multicast_membership(s, &multicast_ip, &mut joined_iface);
                let _ = s.set_multicast_loop_v4(false);
                let _ = s.set_multicast_ttl_v4(4);
                let _ = s.set_read_timeout(Some(Duration::from_millis(250)));
            }

            // Dedicated bounded worker for LocalSend v2 HTTPS POST /api/localsend/v2/register
            // replies to incoming multicast announcements (zero unbounded thread spawning).
            let (reply_tx, reply_rx) = mpsc::sync_channel::<RegisterReplyJob>(16);
            let reply_stop = Arc::clone(&stop_flag);
            let reply_peer_tx = peer_tx.clone();
            let reply_identity = config.identity.clone();
            let _ = std::thread::Builder::new()
                .name("renku-drop-reg-reply".to_string())
                .spawn(move || {
                    while !reply_stop.load(Ordering::Relaxed) {
                        match reply_rx.recv_timeout(Duration::from_millis(250)) {
                            Ok(job) => {
                                if reply_stop.load(Ordering::Relaxed) {
                                    break;
                                }
                                let ip_str = job.ip.to_string();
                                if let Ok(peer) = register_with_peer(
                                    &ip_str,
                                    job.port,
                                    true,
                                    job.expected_fp,
                                    reply_identity.as_deref(),
                                    &job.announcement,
                                    PeerTimeouts {
                                        connect: Duration::from_millis(1500),
                                        io: Duration::from_secs(3),
                                    },
                                ) && !reply_stop.load(Ordering::Relaxed)
                                {
                                    let _ = reply_peer_tx.try_send(peer);
                                }
                            }
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        }
                    }
                });

            let mut alias = config.alias;
            let scan_identity = config.identity;
            let scan_running = Arc::new(AtomicBool::new(false));
            let mut pending_rescan = false;
            let send_udp = |announce: bool, current_alias: &str, dest: SocketAddr| {
                let Some(ref s) = sock else {
                    return;
                };
                let pkt = build_announcement(
                    current_alias,
                    &config.fingerprint,
                    config.server_port,
                    &config.protocol,
                    announce,
                );
                if let Ok(json) = serde_json::to_vec(&pkt) {
                    let _ = s.send_to(&json, dest);
                }
            };

            let trigger_scan = |current_alias: &str,
                                last_scan: &mut Instant,
                                pending: &mut bool| {
                let ann = build_announcement(
                    current_alias,
                    &config.fingerprint,
                    config.server_port,
                    &config.protocol,
                    false,
                );
                if spawn_lan_scan_if_idle(
                    &scan_running,
                    &stop_flag,
                    config.multicast_port,
                    scan_identity.clone(),
                    ann,
                    &peer_tx,
                ) {
                    *last_scan = Instant::now();
                    *pending = false;
                } else if scan_running.load(Ordering::Acquire) {
                    *pending = true;
                }
            };

            // Initial discovery: UDP multicast announce + coalesced /24 HTTPS register scan.
            let mut last_announce = Instant::now();
            let mut last_lan_scan = Instant::now();
            send_udp(true, &alias, SocketAddr::V4(multicast_dest));
            trigger_scan(&alias, &mut last_lan_scan, &mut pending_rescan);

            let mut last_global_udp_reply = Instant::now() - GLOBAL_MULTICAST_REPLY_INTERVAL;
            let mut last_global_reg_reply = Instant::now() - GLOBAL_REGISTER_REPLY_INTERVAL;
            let mut reply_cooldowns: HashMap<Ipv4Addr, Instant> = HashMap::new();
            let mut buf = [0u8; 4096];

            while !stop_flag.load(Ordering::Relaxed) {
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        DiscoveryCmd::AnnounceNow => {
                            if let Some(ref s) = sock {
                                ensure_multicast_membership(s, &multicast_ip, &mut joined_iface);
                            }
                            send_udp(true, &alias, SocketAddr::V4(multicast_dest));
                            last_announce = Instant::now();
                            trigger_scan(&alias, &mut last_lan_scan, &mut pending_rescan);
                        }
                        DiscoveryCmd::UpdateAlias(new_alias) => {
                            alias = new_alias;
                            if let Some(ref s) = sock {
                                ensure_multicast_membership(s, &multicast_ip, &mut joined_iface);
                            }
                            send_udp(true, &alias, SocketAddr::V4(multicast_dest));
                            last_announce = Instant::now();
                            trigger_scan(&alias, &mut last_lan_scan, &mut pending_rescan);
                        }
                        DiscoveryCmd::Stop => {
                            stop_flag.store(true, Ordering::SeqCst);
                            return;
                        }
                    }
                }

                if pending_rescan && !scan_running.load(Ordering::Acquire) {
                    trigger_scan(&alias, &mut last_lan_scan, &mut pending_rescan);
                }

                if last_announce.elapsed() >= Duration::from_secs(12) {
                    if let Some(ref s) = sock {
                        ensure_multicast_membership(s, &multicast_ip, &mut joined_iface);
                    }
                    send_udp(true, &alias, SocketAddr::V4(multicast_dest));
                    last_announce = Instant::now();
                }

                if last_lan_scan.elapsed() >= LAN_SCAN_INTERVAL {
                    trigger_scan(&alias, &mut last_lan_scan, &mut pending_rescan);
                }

                if let Some(ref s) = sock {
                    if let Ok((n, src)) = s.recv_from(&mut buf) {
                        let src_ip = src.ip().to_string();
                        if let Some((peer, wants_reply)) =
                            parse_announcement_packet(&buf[..n], src_ip, &config.fingerprint)
                        {
                            let peer_port = peer.port;
                            let peer_https = peer.is_https();
                            let peer_fp = peer.fingerprint.clone();
                            let _ = peer_tx.try_send(peer);

                            if wants_reply
                                && let IpAddr::V4(v4) = src.ip()
                                && is_lan_ipv4(v4)
                            {
                                let local_ip = detect_local_ipv4_addr();
                                let same_subnet = local_ip
                                    .map(|lip| v4 != lip && is_same_slash24(v4, lip))
                                    .unwrap_or(true);
                                let now = Instant::now();
                                reply_cooldowns.retain(|_, ts| {
                                    now.duration_since(*ts) < MULTICAST_REPLY_COOLDOWN
                                });
                                let per_ip_allowed = !reply_cooldowns.contains_key(&v4)
                                    && reply_cooldowns.len() < MAX_TRACKED_REPLY_PEERS;
                                if same_subnet && per_ip_allowed {
                                    reply_cooldowns.insert(v4, now);
                                    // LocalSend v2 primary reply: HTTPS POST /api/localsend/v2/register
                                    // (restricted to unprivileged ports >= 1024 and same /24 LAN)
                                    if peer_https
                                        && peer_port >= 1024
                                        && now.duration_since(last_global_reg_reply)
                                            >= GLOBAL_REGISTER_REPLY_INTERVAL
                                    {
                                        last_global_reg_reply = now;
                                        let expected_fp =
                                            is_valid_sha256_hex(&peer_fp).then_some(peer_fp);
                                        let _ = reply_tx.try_send(RegisterReplyJob {
                                            ip: v4,
                                            port: peer_port,
                                            expected_fp,
                                            announcement: build_announcement(
                                                &alias,
                                                &config.fingerprint,
                                                config.server_port,
                                                &config.protocol,
                                                false,
                                            ),
                                        });
                                    }
                                    // Global-rate-limited UDP multicast fallback reply (announce: false)
                                    if now.duration_since(last_global_udp_reply)
                                        >= GLOBAL_MULTICAST_REPLY_INTERVAL
                                    {
                                        last_global_udp_reply = now;
                                        send_udp(false, &alias, SocketAddr::V4(multicast_dest));
                                    }
                                }
                            }
                        }
                    }
                } else {
                    std::thread::sleep(Duration::from_millis(250));
                }
            }
        });

    DiscoveryHandle { cmd_tx, stop }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_localsend_announcement_and_ignores_self() {
        let json = br#"{"alias":"iPhone","version":"2.1","deviceModel":"iPhone 15","deviceType":"mobile","fingerprint":"AABB1122","port":53317,"protocol":"https","download":false,"announce":true}"#;
        let (peer, wants_reply) =
            parse_announcement_packet(json, "192.168.1.42".into(), "SELF9999").unwrap();
        assert_eq!(peer.alias, "iPhone");
        assert_eq!(peer.device_type, "mobile");
        assert_eq!(peer.port, 53317);
        assert!(wants_reply);

        // Own fingerprint is ignored
        assert!(parse_announcement_packet(json, "192.168.1.42".into(), "AABB1122").is_none());
    }

    #[test]
    fn lan_ipv4_filter_and_subnet_targets_are_strictly_bounded() {
        assert!(is_lan_ipv4(Ipv4Addr::new(192, 168, 86, 33)));
        assert!(is_lan_ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert!(is_lan_ipv4(Ipv4Addr::new(172, 16, 1, 10)));
        assert!(is_lan_ipv4(Ipv4Addr::new(172, 31, 255, 254)));
        assert!(is_lan_ipv4(Ipv4Addr::new(169, 254, 10, 20)));
        // Explicitly reject cloud IMDS, loopback, unspecified, multicast, broadcast, CGNAT, public
        assert!(!is_lan_ipv4(Ipv4Addr::new(169, 254, 169, 254)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(0, 0, 0, 0)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(224, 0, 0, 167)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(255, 255, 255, 255)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(172, 15, 255, 255)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(172, 32, 0, 1)));
        assert!(!is_lan_ipv4(Ipv4Addr::new(8, 8, 8, 8)));

        assert!(is_same_slash24(
            Ipv4Addr::new(192, 168, 86, 10),
            Ipv4Addr::new(192, 168, 86, 33)
        ));
        assert!(!is_same_slash24(
            Ipv4Addr::new(192, 168, 87, 10),
            Ipv4Addr::new(192, 168, 86, 33)
        ));

        let targets = subnet_scan_targets(Ipv4Addr::new(192, 168, 86, 33));
        assert_eq!(targets.len(), 253);
        assert!(!targets.contains(&Ipv4Addr::new(192, 168, 86, 0)));
        assert!(!targets.contains(&Ipv4Addr::new(192, 168, 86, 33)));
        assert!(!targets.contains(&Ipv4Addr::new(192, 168, 86, 255)));
        assert!(targets.contains(&Ipv4Addr::new(192, 168, 86, 1)));
        assert!(targets.contains(&Ipv4Addr::new(192, 168, 86, 254)));

        // Link-local 169.254.169.x must exclude cloud metadata .254
        let ll_targets = subnet_scan_targets(Ipv4Addr::new(169, 254, 169, 5));
        assert!(!ll_targets.contains(&CLOUD_METADATA_IP));

        // Public & loopback IPs never generate scan targets
        assert!(subnet_scan_targets(Ipv4Addr::new(127, 0, 0, 1)).is_empty());
        assert!(subnet_scan_targets(Ipv4Addr::new(1, 1, 1, 1)).is_empty());
    }

    #[test]
    fn scan_targets_with_register_discovers_live_peer_honors_stop_and_skips_self() {
        use crate::model::{DropSettings, ReceiveMode, random_hex};
        use crate::protocol::{ServerEvent, start_drop_server};
        use crate::tls::TlsIdentity;

        let dl = std::env::temp_dir().join(format!(
            "renku_drop_scan_{}_{}",
            std::process::id(),
            random_hex(6).unwrap()
        ));
        let _ = std::fs::remove_dir_all(&dl);
        std::fs::create_dir_all(&dl).unwrap();

        let srv_id = TlsIdentity::generate_ephemeral().unwrap();
        let (ev_tx, ev_rx) = mpsc::sync_channel::<ServerEvent>(16);
        let mut server = start_drop_server(
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            srv_id.clone(),
            DropSettings {
                alias: "ScannedPhone".into(),
                receive_mode: ReceiveMode::AskFirst,
                pin: None,
                download_dir: dl.clone(),
                port: 0,
            },
            true,
            ev_tx,
        )
        .unwrap();

        let (peer_tx, peer_rx) = mpsc::sync_channel::<PeerDevice>(16);
        let stop = Arc::new(AtomicBool::new(false));
        let cli_id = Arc::new(TlsIdentity::generate_ephemeral().unwrap());
        let srv_arc = Arc::new(srv_id.clone());
        let ann = build_announcement("RenkuOS", &cli_id.fingerprint, 53317, "https", false);

        let timeouts = PeerTimeouts {
            connect: Duration::from_millis(500),
            io: Duration::from_secs(2),
        };
        // 1. Live HTTPS server is discovered and receives PeerRegistered
        scan_targets_with_register(
            vec![Ipv4Addr::LOCALHOST],
            server.local_addr.port(),
            Some(Arc::clone(&cli_id)),
            ann.clone(),
            peer_tx.clone(),
            Arc::clone(&stop),
            timeouts,
        );
        let found = peer_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(found.alias, "ScannedPhone");
        assert_eq!(found.fingerprint, srv_id.fingerprint);

        let mut got_reg = false;
        for _ in 0..10 {
            if let Ok(ServerEvent::PeerRegistered(p)) = ev_rx.recv_timeout(Duration::from_secs(1))
                && p.alias == "RenkuOS"
                && p.fingerprint == cli_id.fingerprint
            {
                got_reg = true;
                break;
            }
        }
        assert!(got_reg, "live peer must receive /register callback from scan");

        // 2. Self-fingerprint is rejected during scan
        let self_ann = build_announcement("RenkuOS", &srv_id.fingerprint, 53317, "https", false);
        scan_targets_with_register(
            vec![Ipv4Addr::LOCALHOST],
            server.local_addr.port(),
            Some(srv_arc),
            self_ann,
            peer_tx.clone(),
            Arc::clone(&stop),
            timeouts,
        );
        assert!(peer_rx.try_recv().is_err());

        // 3. stop_flag = true aborts scan immediately without emitting peers
        stop.store(true, Ordering::SeqCst);
        scan_targets_with_register(
            vec![Ipv4Addr::LOCALHOST],
            server.local_addr.port(),
            Some(cli_id),
            ann,
            peer_tx,
            Arc::clone(&stop),
            timeouts,
        );
        assert!(peer_rx.try_recv().is_err());

        server.stop();
        let _ = std::fs::remove_dir_all(&dl);
    }
}
