//! Saf Rust Sıfır-Sürücü (Zero-Driver) DPI Atlatma Proxy Motoru (HTTP/HTTPS + SOCKS5)
//! ve Windows WinINet Sistem Proxy Yöneticisi.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::doh::CleanDnsResolver;
use crate::packet::{parse_tls_client_hello_sni, split_tls_record_payload, tamper_http_host_case};
use crate::presets::{DpiConfig, TlsSplitMode};

const PREWARM_HOSTS: &[&str] = &[
    "discord.com",
    "gateway.discord.gg",
    "cdn.discordapp.com",
    "media.discordapp.net",
    "images-ext-1.discordapp.net",
    "roblox.com",
    "www.roblox.com",
    "apis.roblox.com",
    "games.roblox.com",
    "thumbnails.roblox.com",
    "assetdelivery.roblox.com",
    "clientsettings.roblox.com",
    "clientsettingscdn.roblox.com",
    "friends.roblox.com",
    "locale.roblox.com",
    "notifications.roblox.com",
    "accountsettings.roblox.com",
    "ecsv2.roblox.com",
    "presence.roblox.com",
    "avatar.roblox.com",
    "users.roblox.com",
    "tr.rbxcdn.com",
    "t0.rbxcdn.com",
    "t1.rbxcdn.com",
    "t2.rbxcdn.com",
    "t3.rbxcdn.com",
    "t4.rbxcdn.com",
    "t5.rbxcdn.com",
    "t6.rbxcdn.com",
    "t7.rbxcdn.com",
    "c0.rbxcdn.com",
    "images.rbxcdn.com",
];

#[derive(Default)]
pub struct ProxyStats {
    pub connections: AtomicU64,
    pub tls_splits: AtomicU64,
    pub http_tampers: AtomicU64,
    pub errors: AtomicU64,
}

pub struct ProxyEngine {
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    #[allow(dead_code)]
    pub stats: Arc<ProxyStats>,
}

impl ProxyEngine {
    pub fn start(
        listen_addr: String,
        cfg: DpiConfig,
        doh_endpoint: Option<String>,
    ) -> Result<Self, String> {
        let listener = TcpListener::bind(&listen_addr)
            .map_err(|e| format!("Proxy bind hatası ({listen_addr}): {e}"))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| format!("Proxy nonblocking hatası: {e}"))?;

        let udp_dns = format!("{}:{}", cfg.custom_dns_v4, cfg.custom_dns_port);
        let resolver = doh_endpoint.map(|ep| {
            let r = CleanDnsResolver::new(ep, udp_dns);
            r.prewarm(PREWARM_HOSTS);
            r
        });

        let running = Arc::new(AtomicBool::new(true));
        let stats = Arc::new(ProxyStats::default());
        let r_flag = Arc::clone(&running);
        let s_clone = Arc::clone(&stats);

        let handle = thread::Builder::new()
            .name("nopus-proxy".into())
            .spawn(move || {
                while r_flag.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((client, _)) => {
                            let cfg_c = cfg.clone();
                            let res_c = resolver.clone();
                            let st_c = Arc::clone(&s_clone);
                            let rf_c = Arc::clone(&r_flag);
                            thread::spawn(move || {
                                handle_client(client, cfg_c, res_c, st_c, rf_c);
                            });
                        }
                        Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(12));
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("Proxy iş parçacığı hatası: {e}"))?;

        Ok(Self {
            running,
            handle: Some(handle),
            stats,
        })
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ProxyEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn handle_client(
    mut client: TcpStream,
    cfg: DpiConfig,
    resolver: Option<CleanDnsResolver>,
    stats: Arc<ProxyStats>,
    running: Arc<AtomicBool>,
) {
    let _ = client.set_nonblocking(false);
    let _ = client.set_nodelay(true);
    let _ = client.set_read_timeout(Some(Duration::from_secs(20)));
    stats.connections.fetch_add(1, Ordering::Relaxed);

    let mut initial = Vec::with_capacity(2048);
    let mut chunk = [0u8; 4096];
    loop {
        match client.read(&mut chunk) {
            Ok(0) | Err(_) => return,
            Ok(n) => {
                initial.extend_from_slice(&chunk[..n]);
                if initial[0] == 0x05 || initial.windows(4).any(|w| w == b"\r\n\r\n") || initial.len() > 16384 {
                    break;
                }
            }
        }
    }
    if initial.is_empty() {
        return;
    }

    // SOCKS5 otomatik algılama (ilk bayt 0x05)
    if initial[0] == 0x05 {
        handle_socks5(client, &initial, cfg, resolver, stats, running);
        return;
    }

    let req_str = String::from_utf8_lossy(&initial);
    let first_line = match req_str.lines().next() {
        Some(l) => l.trim(),
        None => return,
    };
    let mut parts = first_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");

    if method.eq_ignore_ascii_case("CONNECT") {
        let (host, port) = split_host_port(target, 443);
        let mut upstream = match connect_upstream(&host, port, resolver.as_ref()) {
            Ok(s) => s,
            Err(_) => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                return;
            }
        };
        let _ = upstream.set_nodelay(true);

        if client
            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .is_err()
        {
            return;
        }

        let mut hello_buf = [0u8; 16384];
        match client.read(&mut hello_buf) {
            Ok(hn) if hn > 0 => {
                if send_tls_with_dpi(&mut upstream, &hello_buf[..hn], &cfg).is_err() {
                    stats.errors.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                stats.tls_splits.fetch_add(1, Ordering::Relaxed);
            }
            _ => return,
        }

        tunnel_bidirectional(client, upstream, running);
    } else if !method.is_empty() && !target.is_empty() {
        let (host, port, path_req) = parse_http_proxy_target(&initial, target);
        let mut upstream = match connect_upstream(&host, port, resolver.as_ref()) {
            Ok(s) => s,
            Err(_) => {
                stats.errors.fetch_add(1, Ordering::Relaxed);
                let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\n\r\n");
                return;
            }
        };
        let _ = upstream.set_nodelay(true);

        let mut payload = path_req;
        if cfg.http_host_case && tamper_http_host_case(&mut payload) {
            stats.http_tampers.fetch_add(1, Ordering::Relaxed);
        }

        let frag = (cfg.http_frag_size as usize).clamp(1, 2);
        if payload.len() > frag + 4 {
            let _ = upstream.write_all(&payload[..frag]);
            let _ = upstream.flush();
            thread::sleep(Duration::from_millis(2));
            if upstream.write_all(&payload[frag..]).is_err() {
                return;
            }
        } else if upstream.write_all(&payload).is_err() {
            return;
        }

        tunnel_bidirectional(client, upstream, running);
    }
}

fn handle_socks5(
    mut client: TcpStream,
    first_buf: &[u8],
    cfg: DpiConfig,
    resolver: Option<CleanDnsResolver>,
    stats: Arc<ProxyStats>,
    running: Arc<AtomicBool>,
) {
    let mut buf = first_buf.to_vec();
    while buf.len() < 2 {
        let mut tmp = [0u8; 64];
        match client.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }
    let nmethods = buf[1] as usize;
    let greeting_len = 2 + nmethods;
    while buf.len() < greeting_len {
        let mut tmp = [0u8; 256];
        match client.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => buf.extend_from_slice(&tmp[..n]),
        }
    }

    if !buf[2..greeting_len].contains(&0x00) {
        let _ = client.write_all(&[0x05, 0xFF]);
        return;
    }
    if client.write_all(&[0x05, 0x00]).is_err() {
        return;
    }

    let mut req_buf = buf[greeting_len..].to_vec();
    while req_buf.len() < 5 {
        let mut tmp = [0u8; 512];
        match client.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
        }
    }

    if req_buf[0] != 0x05 || req_buf[1] != 0x01 {
        let _ = client.write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
        return;
    }

    let needed = match req_buf[3] {
        0x01 => 10,
        0x03 => 5 + req_buf[4] as usize + 2,
        0x04 => 22,
        _ => {
            let _ = client.write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return;
        }
    };
    while req_buf.len() < needed {
        let mut tmp = [0u8; 512];
        match client.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => req_buf.extend_from_slice(&tmp[..n]),
        }
    }

    let (host, port) = match req_buf[3] {
        0x01 => {
            let ip = Ipv4Addr::new(req_buf[4], req_buf[5], req_buf[6], req_buf[7]);
            let p = u16::from_be_bytes([req_buf[8], req_buf[9]]);
            (ip.to_string(), p)
        }
        0x03 => {
            let dlen = req_buf[4] as usize;
            let h = String::from_utf8_lossy(&req_buf[5..5 + dlen]).to_string();
            let p = u16::from_be_bytes([req_buf[5 + dlen], req_buf[6 + dlen]]);
            (h, p)
        }
        0x04 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&req_buf[4..20]);
            let ip = std::net::Ipv6Addr::from(octets);
            let p = u16::from_be_bytes([req_buf[20], req_buf[21]]);
            (ip.to_string(), p)
        }
        _ => unreachable!(),
    };

    let mut upstream = match connect_upstream(&host, port, resolver.as_ref()) {
        Ok(s) => s,
        Err(_) => {
            stats.errors.fetch_add(1, Ordering::Relaxed);
            let _ = client.write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            return;
        }
    };
    let _ = upstream.set_nodelay(true);

    if client
        .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
        .is_err()
    {
        return;
    }

    let mut extra = req_buf[needed..].to_vec();
    if extra.is_empty() {
        let mut first_data = [0u8; 16384];
        match client.read(&mut first_data) {
            Ok(dn) if dn > 0 => extra.extend_from_slice(&first_data[..dn]),
            _ => return,
        }
    }

    if extra[0] == 0x16 {
        if send_tls_with_dpi(&mut upstream, &extra, &cfg).is_err() {
            return;
        }
        stats.tls_splits.fetch_add(1, Ordering::Relaxed);
    } else {
        if cfg.http_host_case && tamper_http_host_case(&mut extra) {
            stats.http_tampers.fetch_add(1, Ordering::Relaxed);
        }
        if upstream.write_all(&extra).is_err() {
            return;
        }
    }

    tunnel_bidirectional(client, upstream, running);
}

#[cfg(target_os = "windows")]
fn send_oob_urgent_byte(stream: &TcpStream, byte: u8) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{send, MSG_OOB, SOCKET};
    let sock = stream.as_raw_socket() as SOCKET;
    let buf = [byte];
    unsafe {
        let _ = send(sock, buf.as_ptr(), 1, MSG_OOB as i32);
    }
}

#[cfg(not(target_os = "windows"))]
fn send_oob_urgent_byte(_stream: &TcpStream, _byte: u8) {}

fn send_tls_with_dpi(upstream: &mut TcpStream, data: &[u8], cfg: &DpiConfig) -> std::io::Result<()> {
    if cfg.tls_split_mode == TlsSplitMode::None || data.len() < 16 {
        return upstream.write_all(data);
    }

    if cfg.tls_split_mode == TlsSplitMode::OneByteSplit {
        // GameMod: minimum gecikmeli tek bayt kesim (sıfır ping)
        upstream.write_all(&data[..1])?;
        upstream.flush()?;
        thread::sleep(Duration::from_millis(1));
        if let Some(sni) = parse_tls_client_hello_sni(data) {
            let sni_mid = sni.sni_offset + sni.sni_len / 2;
            if sni_mid > 2 && sni_mid < data.len() - 1 {
                upstream.write_all(&data[1..sni_mid])?;
                upstream.flush()?;
                return upstream.write_all(&data[sni_mid..]);
            }
        }
        return upstream.write_all(&data[1..]);
    }

    if cfg.tls_split_mode == TlsSplitMode::OobAndEarlySplit {
        // GuardPass: Çoklu erken kesim + SNI üçlü bölme (+ opsiyonel OOB)
        upstream.write_all(&data[..1])?;
        upstream.flush()?;
        thread::sleep(Duration::from_millis(1));
        upstream.write_all(&data[1..2])?;
        upstream.flush()?;
        thread::sleep(Duration::from_millis(1));
        if cfg.oob_inject {
            send_oob_urgent_byte(upstream, b'!');
        }
        if let Some(sni) = parse_tls_client_hello_sni(data) {
            let s1 = sni.sni_offset.saturating_add(1).clamp(3, data.len() - 2);
            let s2 = (sni.sni_offset + sni.sni_len / 2).clamp(s1 + 1, data.len() - 1);
            upstream.write_all(&data[2..s1])?;
            upstream.flush()?;
            thread::sleep(Duration::from_millis(1));
            upstream.write_all(&data[s1..s2])?;
            upstream.flush()?;
            return upstream.write_all(&data[s2..]);
        }
        return upstream.write_all(&data[2..]);
    }

    if cfg.tls_split_mode == TlsSplitMode::RecordSplit {
        if let Some(sni) = parse_tls_client_hello_sni(data) {
            let body_split = (sni.sni_offset + sni.sni_len / 2).saturating_sub(5).max(8);
            if let Some(rec_split) = split_tls_record_payload(data, body_split) {
                upstream.write_all(&rec_split[..2])?;
                upstream.flush()?;
                thread::sleep(Duration::from_millis(2));
                return upstream.write_all(&rec_split[2..]);
            }
        }
    }

    // Otomatik (TwoByteAndSni): 2 bayt başlangıç kesimi + SNI ortasından bölme
    let head_cut = (cfg.https_frag_size as usize).clamp(1, 2);
    upstream.write_all(&data[..head_cut])?;
    upstream.flush()?;
    thread::sleep(Duration::from_millis(2));

    if cfg.tls_split_mode == TlsSplitMode::UltraDisorder {
        let mut pos = head_cut;
        let limit = data.len().min(96);
        while pos < limit {
            let end = (pos + 2).min(data.len());
            upstream.write_all(&data[pos..end])?;
            upstream.flush()?;
            thread::sleep(Duration::from_millis(1));
            pos = end;
        }
        if pos < data.len() {
            return upstream.write_all(&data[pos..]);
        }
        return Ok(());
    }

    if cfg.frag_by_sni {
        if let Some(sni) = parse_tls_client_hello_sni(data) {
            let sni_mid = sni.sni_offset + sni.sni_len / 2;
            if sni_mid > head_cut + 2 && sni_mid < data.len() - 1 {
                upstream.write_all(&data[head_cut..sni_mid])?;
                upstream.flush()?;
                thread::sleep(Duration::from_millis(1));
                return upstream.write_all(&data[sni_mid..]);
            }
        }
    }

    upstream.write_all(&data[head_cut..])
}

fn connect_upstream(
    host: &str,
    port: u16,
    resolver: Option<&CleanDnsResolver>,
) -> std::io::Result<TcpStream> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(5));
    }

    if let Some(res) = resolver {
        let ips = res.resolve_ipv4(host);
        for ip in ips {
            if let Ok(sock) =
                TcpStream::connect_timeout(&SocketAddr::new(IpAddr::V4(ip), port), Duration::from_secs(4))
            {
                return Ok(sock);
            }
        }
    }

    // Sistem DNS'ine düşerken bilinen BTK engel IP'sini dışla
    let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
    for addr in addrs {
        if let IpAddr::V4(v4) = addr.ip() {
            if v4 == Ipv4Addr::new(195, 175, 254, 2) {
                continue;
            }
        }
        if let Ok(sock) = TcpStream::connect_timeout(&addr, Duration::from_secs(4)) {
            return Ok(sock);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::NotFound,
        "Bağlanılacak adres çözümlenemedi",
    ))
}

fn tunnel_bidirectional(mut client: TcpStream, mut upstream: TcpStream, running: Arc<AtomicBool>) {
    let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = upstream.set_read_timeout(Some(Duration::from_secs(3)));

    let mut c2 = match client.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut u2 = match upstream.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let r2 = Arc::clone(&running);

    let t = thread::spawn(move || {
        let mut buf = [0u8; 65536];
        while r2.load(Ordering::Relaxed) {
            match c2.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if u2.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::TimedOut
                        || e.kind() == std::io::ErrorKind::WouldBlock =>
                {
                    continue;
                }
                Err(_) => break,
            }
        }
        let _ = u2.shutdown(std::net::Shutdown::Write);
    });

    let mut buf = [0u8; 65536];
    while running.load(Ordering::Relaxed) {
        match upstream.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => {
                if client.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                continue;
            }
            Err(_) => break,
        }
    }
    let _ = client.shutdown(std::net::Shutdown::Write);
    let _ = t.join();
}

fn split_host_port(target: &str, default_port: u16) -> (String, u16) {
    if let Some(idx) = target.rfind(':') {
        if let Ok(port) = target[idx + 1..].parse::<u16>() {
            return (
                target[..idx]
                    .trim_matches(|c| c == '[' || c == ']')
                    .to_string(),
                port,
            );
        }
    }
    (target.to_string(), default_port)
}

fn parse_http_proxy_target(raw: &[u8], target: &str) -> (String, u16, Vec<u8>) {
    let s = String::from_utf8_lossy(raw);
    let mut host = String::new();
    let mut port = 80u16;

    if let Some(rest) = target.strip_prefix("http://") {
        let (hp, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, "/"),
        };
        let (h, p) = split_host_port(hp, 80);
        host = h;
        port = p;
        let rewritten = s.replacen(target, path, 1);
        return (host, port, rewritten.into_bytes());
    }

    for line in s.lines() {
        if let Some((k, v)) = line.split_once(':') {
            if k.trim().eq_ignore_ascii_case("host") {
                let (h, p) = split_host_port(v.trim(), 80);
                host = h;
                port = p;
                break;
            }
        }
    }
    (host, port, raw.to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::doh::build_proxied_agent;
    use crate::presets::PresetId;

    #[test]
    #[ignore]
    fn live_proxy_reaches_discord_on_this_isp() {
        let cfg = DpiConfig::from_preset(PresetId::Otomatik);
        let mut engine = ProxyEngine::start(
            "127.0.0.1:18881".into(),
            cfg.clone(),
            Some(cfg.doh_endpoint.clone()),
        )
        .expect("proxy start");

        let agent = build_proxied_agent(8, "127.0.0.1:18881").expect("proxied agent");
        let resp = agent.get("https://discord.com").call().expect("discord reachable");
        assert!(resp.status().as_u16() < 400);
        assert!(engine.stats.tls_splits.load(Ordering::Relaxed) >= 1);
        engine.stop();
    }

    #[test]
    #[ignore]
    fn live_guardpass_reaches_discord_and_roblox() {
        let cfg = DpiConfig::from_preset(PresetId::GuardPass);
        let mut engine = ProxyEngine::start(
            "127.0.0.1:18882".into(),
            cfg.clone(),
            Some(cfg.doh_endpoint.clone()),
        )
        .expect("proxy start");

        let agent = build_proxied_agent(8, "127.0.0.1:18882").expect("proxied agent");
        let r1 = agent.get("https://discord.com").call().expect("discord ok");
        assert!(r1.status().as_u16() < 400);
        let r2 = agent
            .get("https://thumbnails.roblox.com/v1/games/icons?universeIds=1&size=150x150&format=Png")
            .call()
            .expect("roblox thumbnails ok");
        assert!(r2.status().as_u16() < 400);
        engine.stop();
    }

    #[test]
    #[ignore]
    fn live_socks5h_reaches_roblox_cdn_like_desktop_client() {
        let cfg = DpiConfig::from_preset(PresetId::Otomatik);
        let mut engine = ProxyEngine::start(
            "127.0.0.1:18883".into(),
            cfg.clone(),
            Some(cfg.doh_endpoint.clone()),
        )
        .expect("proxy start");

        let out = std::process::Command::new("curl.exe")
            .args([
                "-sS",
                "-o",
                "NUL",
                "-w",
                "%{http_code}",
                "--proxy",
                "socks5h://127.0.0.1:18883",
                "https://thumbnails.roblox.com/v1/games/icons?universeIds=1&size=150x150&format=Png",
            ])
            .output()
            .expect("curl run");
        let code = String::from_utf8_lossy(&out.stdout);
        assert_eq!(code.trim(), "200", "stderr: {}", String::from_utf8_lossy(&out.stderr));
        engine.stop();
    }

    #[test]
    #[ignore]
    fn live_gamemod_reaches_discord_and_roblox_cdn() {
        let cfg = DpiConfig::from_preset(PresetId::GameMod);
        let mut engine = ProxyEngine::start(
            "127.0.0.1:18884".into(),
            cfg.clone(),
            Some(cfg.doh_endpoint.clone()),
        )
        .expect("proxy start");

        let agent = build_proxied_agent(8, "127.0.0.1:18884").expect("proxied agent");
        let r1 = agent.get("https://discord.com").call().expect("discord ok");
        assert!(r1.status().as_u16() < 400);

        let r2 = agent
            .get("https://tr.rbxcdn.com/180DAY-test")
            .call();
        assert!(
            matches!(r2, Ok(_) | Err(ureq::Error::StatusCode(400..=499))),
            "tr.rbxcdn.com unexpected result: {r2:?}"
        );
        engine.stop();
    }
}
