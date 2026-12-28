// Copyright 2026, RenkuOS Contributors.
// SPDX-License-Identifier: MIT

#![forbid(unsafe_code)]

use crate::model::{
    AnnouncementDto, LOCALSEND_MULTICAST_ADDR, LOCALSEND_PROTOCOL_VERSION, PeerDevice,
    now_epoch_secs, sanitize_alias, sanitize_display_text,
};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant};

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

/// Best-effort detection of the primary outbound LAN IPv4 address without sending packets.
pub fn detect_local_ipv4() -> String {
    if let Ok(sock) = UdpSocket::bind("0.0.0.0:0")
        && sock.connect("192.0.2.1:80").is_ok()
        && let Ok(SocketAddr::V4(v4)) = sock.local_addr()
        && !v4.ip().is_loopback()
        && !v4.ip().is_unspecified()
    {
        return v4.ip().to_string();
    }
    "127.0.0.1".to_string()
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
    let fp = sanitize_display_text(&dto.fingerprint);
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
        version: sanitize_display_text(&dto.version),
        device_model: dto
            .device_model
            .as_deref()
            .map(sanitize_display_text)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Device".to_string()),
        device_type: dto
            .device_type
            .as_deref()
            .map(sanitize_display_text)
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
                    .or_else(|_| UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0)));
            let Ok(sock) = sock else {
                return;
            };
            let _ = sock.join_multicast_v4(&multicast_ip, &Ipv4Addr::UNSPECIFIED);
            let _ = sock.set_multicast_loop_v4(false);
            let _ = sock.set_multicast_ttl_v4(4);
            let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));

            let mut alias = config.alias;
            let send_packet = |announce: bool, current_alias: &str, dest: SocketAddr| {
                let pkt = AnnouncementDto {
                    alias: current_alias.to_string(),
                    version: LOCALSEND_PROTOCOL_VERSION.to_string(),
                    device_model: Some("RenkuOS".to_string()),
                    device_type: Some("desktop".to_string()),
                    fingerprint: config.fingerprint.clone(),
                    port: config.server_port,
                    protocol: config.protocol.clone(),
                    download: false,
                    announce,
                };
                if let Ok(json) = serde_json::to_vec(&pkt) {
                    let _ = sock.send_to(&json, dest);
                }
            };

            send_packet(true, &alias, SocketAddr::V4(multicast_dest));
            let mut last_announce = Instant::now();
            let mut last_reply = Instant::now() - Duration::from_secs(5);
            let mut buf = [0u8; 4096];

            while !stop_flag.load(Ordering::Relaxed) {
                while let Ok(cmd) = cmd_rx.try_recv() {
                    match cmd {
                        DiscoveryCmd::AnnounceNow => {
                            send_packet(true, &alias, SocketAddr::V4(multicast_dest));
                            last_announce = Instant::now();
                        }
                        DiscoveryCmd::UpdateAlias(new_alias) => {
                            alias = new_alias;
                            send_packet(true, &alias, SocketAddr::V4(multicast_dest));
                            last_announce = Instant::now();
                        }
                        DiscoveryCmd::Stop => return,
                    }
                }

                if last_announce.elapsed() >= Duration::from_secs(12) {
                    send_packet(true, &alias, SocketAddr::V4(multicast_dest));
                    last_announce = Instant::now();
                }

                if let Ok((n, src)) = sock.recv_from(&mut buf) {
                    let src_ip = src.ip().to_string();
                    if let Some((peer, wants_reply)) =
                        parse_announcement_packet(&buf[..n], src_ip, &config.fingerprint)
                    {
                        let _ = peer_tx.try_send(peer);
                        if wants_reply && last_reply.elapsed() >= Duration::from_secs(2) {
                            send_packet(false, &alias, src);
                            last_reply = Instant::now();
                        }
                    }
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
}
