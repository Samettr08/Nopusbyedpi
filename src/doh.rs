use std::collections::HashMap;
use std::net::{Ipv4Addr, Ipv6Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

#[derive(Clone)]
struct CachedDns {
    response: Vec<u8>,
    expires_at: Instant,
}

#[derive(Clone)]
struct CachedHostIps {
    ips: Vec<Ipv4Addr>,
    expires_at: Instant,
}

pub struct DohStats {
    pub queries: AtomicU64,
    pub cache_hits: AtomicU64,
    pub errors: AtomicU64,
}

impl DohStats {
    pub fn new() -> Self {
        Self {
            queries: AtomicU64::new(0),
            cache_hits: AtomicU64::new(0),
            errors: AtomicU64::new(0),
        }
    }
}

/// Windows SChannel (native-tls) kullanan ortak ureq HTTP istemcisi.
/// Önemli: ProxyEnable=1 aktifken döngüye girmemek için sistem proxy'sini kapalı tutar.
pub fn build_http_agent(timeout_secs: u64) -> ureq::Agent {
    ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(timeout_secs)))
            .proxy(None)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build(),
    )
}

/// İsteğe bağlı yerel proxy üzerinden test yapmak için ureq istemcisi.
pub fn build_proxied_agent(timeout_secs: u64, proxy_addr: &str) -> Result<ureq::Agent, String> {
    let proxy = ureq::Proxy::new(&format!("http://{proxy_addr}"))
        .map_err(|e| format!("Proxy URI hatası: {e}"))?;
    Ok(ureq::Agent::new_with_config(
        ureq::config::Config::builder()
            .timeout_global(Some(Duration::from_secs(timeout_secs)))
            .proxy(Some(proxy))
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build(),
    ))
}

/// Bilinen Türk Telekom / BTK engel sayfası IP'lerini ayıklar.
fn is_poisoned_btk_ip(ip: Ipv4Addr) -> bool {
    ip == Ipv4Addr::new(195, 175, 254, 2)
}

fn is_poisoned_btk_ipv6(ip: Ipv6Addr) -> bool {
    ip == Ipv6Addr::new(0x2a01, 0x0358, 0x4014, 0x0a00, 0, 0, 0, 3)
}

/// RFC 8484 DNS-over-HTTPS (POST application/dns-message) ile ham DNS paketi çözer.
pub fn resolve_doh_wire(
    agent: &ureq::Agent,
    endpoint: &str,
    dns_query: &[u8],
) -> Result<Vec<u8>, String> {
    let resp = agent
        .post(endpoint)
        .header("Content-Type", "application/dns-message")
        .header("Accept", "application/dns-message")
        .send(dns_query)
        .map_err(|e| format!("DoH HTTP hatası: {e}"))?;

    let bytes = resp
        .into_body()
        .read_to_vec()
        .map_err(|e| format!("DoH yanıt okuma hatası: {e}"))?;
    if bytes.len() < 12 {
        return Err("Geçersiz DoH yanıtı".into());
    }
    Ok(bytes)
}

/// DoH başarısız olursa hızlı alternatif DoH/UDP (77.88.8.8:1253) üzerinden ham DNS yanıtı alır.
pub fn resolve_clean_wire_with_backup(
    agent: &ureq::Agent,
    endpoint: &str,
    dns_query: &[u8],
) -> Result<Vec<u8>, String> {
    if let Ok(bytes) = resolve_doh_wire(agent, endpoint, dns_query) {
        return Ok(bytes);
    }
    let backup = if endpoint.contains("1.1.1.1") {
        "https://dns.google/dns-query"
    } else {
        "https://1.1.1.1/dns-query"
    };
    if let Ok(bytes) = resolve_doh_wire(agent, backup, dns_query) {
        return Ok(bytes);
    }
    // Son çare temiz alternatif port UDP (Yandex 77.88.8.8:1253)
    let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
    let _ = sock.set_read_timeout(Some(Duration::from_millis(1500)));
    sock.send_to(dns_query, "77.88.8.8:1253")
        .map_err(|e| e.to_string())?;
    let mut buf = [0u8; 2048];
    let (n, _) = sock.recv_from(&mut buf).map_err(|e| e.to_string())?;
    if n < 12 {
        return Err("Geçersiz UDP DNS yanıtı".into());
    }
    Ok(buf[..n].to_vec())
}

fn build_a_query_wire(host: &str) -> Option<Vec<u8>> {
    let mut query = Vec::with_capacity(64);
    query.extend_from_slice(&[
        0x13, 0x37, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ]);
    for label in host.split('.') {
        if label.is_empty() || label.len() > 63 {
            return None;
        }
        query.push(label.len() as u8);
        query.extend_from_slice(label.as_bytes());
    }
    query.push(0);
    query.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    Some(query)
}

fn parse_wire_ips(bytes: &[u8]) -> (Vec<Ipv4Addr>, bool) {
    let mut ips = Vec::new();
    let mut poisoned = false;
    if bytes.len() < 12 {
        return (ips, poisoned);
    }
    let ancount = u16::from_be_bytes([bytes[6], bytes[7]]) as usize;
    if ancount == 0 {
        return (ips, poisoned);
    }

    let mut pos = 12;
    while pos < bytes.len() {
        let len = bytes[pos] as usize;
        pos += 1;
        if len == 0 {
            break;
        }
        if len & 0xC0 == 0xC0 {
            pos += 1;
            break;
        }
        pos += len;
    }
    if pos + 4 > bytes.len() {
        return (ips, poisoned);
    }
    pos += 4;

    for _ in 0..ancount {
        if pos >= bytes.len() {
            break;
        }
        if bytes[pos] & 0xC0 == 0xC0 {
            pos += 2;
        } else {
            while pos < bytes.len() {
                let len = bytes[pos] as usize;
                pos += 1;
                if len == 0 {
                    break;
                }
                if len & 0xC0 == 0xC0 {
                    pos += 1;
                    break;
                }
                pos += len;
            }
        }
        if pos + 10 > bytes.len() {
            break;
        }
        let rtype = u16::from_be_bytes([bytes[pos], bytes[pos + 1]]);
        let rdlength = u16::from_be_bytes([bytes[pos + 8], bytes[pos + 9]]) as usize;
        pos += 10;
        if pos + rdlength > bytes.len() {
            break;
        }
        if rtype == 1 && rdlength == 4 {
            let ip = Ipv4Addr::new(bytes[pos], bytes[pos + 1], bytes[pos + 2], bytes[pos + 3]);
            if is_poisoned_btk_ip(ip) {
                poisoned = true;
            } else {
                ips.push(ip);
            }
        } else if rtype == 28 && rdlength == 16 {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[pos..pos + 16]);
            if is_poisoned_btk_ipv6(Ipv6Addr::from(octets)) {
                poisoned = true;
            }
        }
        pos += rdlength;
    }
    (ips, poisoned)
}

fn extract_a_records(bytes: &[u8]) -> Vec<Ipv4Addr> {
    let (ips, poisoned) = parse_wire_ips(bytes);
    if poisoned && ips.is_empty() {
        Vec::new()
    } else {
        ips
    }
}

fn query_udp_dns_a(server: &str, query: &[u8], timeout_ms: u64) -> Vec<Ipv4Addr> {
    let Ok(sock) = UdpSocket::bind("0.0.0.0:0") else {
        return Vec::new();
    };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(timeout_ms)));
    if sock.send_to(query, server).is_err() {
        return Vec::new();
    }
    let mut buf = [0u8; 1024];
    match sock.recv_from(&mut buf) {
        Ok((n, _)) => extract_a_records(&buf[..n]),
        Err(_) => Vec::new(),
    }
}

/// Önbellekli temiz paralel DNS çözücü (yarışan UDP + DoH + önbellek ön ısıtma).
#[derive(Clone)]
pub struct CleanDnsResolver {
    cache: Arc<Mutex<HashMap<String, CachedHostIps>>>,
    agent: ureq::Agent,
    doh_endpoint: String,
    udp_dns: String,
}

impl CleanDnsResolver {
    pub fn new(doh_endpoint: String, udp_dns: String) -> Self {
        Self {
            cache: Arc::new(Mutex::new(HashMap::new())),
            agent: build_http_agent(3),
            doh_endpoint,
            udp_dns,
        }
    }

    pub fn prewarm(&self, hosts: &[&str]) {
        let resolver = self.clone();
        let list: Vec<String> = hosts.iter().map(|s| (*s).to_string()).collect();
        thread::spawn(move || {
            for chunk in list.chunks(6) {
                let mut handles = Vec::new();
                for host in chunk {
                    let r = resolver.clone();
                    let h = host.clone();
                    handles.push(thread::spawn(move || {
                        let _ = r.resolve_ipv4(&h);
                    }));
                }
                for h in handles {
                    let _ = h.join();
                }
            }
        });
    }

    pub fn resolve_ipv4(&self, host: &str) -> Vec<Ipv4Addr> {
        let key = host.to_ascii_lowercase();
        if let Ok(guard) = self.cache.lock() {
            if let Some(hit) = guard.get(&key) {
                if hit.expires_at > Instant::now() && !hit.ips.is_empty() {
                    return hit.ips.clone();
                }
            }
        }

        let Some(query) = build_a_query_wire(&key) else {
            return Vec::new();
        };

        let (tx, rx) = mpsc::channel::<Vec<Ipv4Addr>>();

        // Yarış 1: Tercih edilen temiz UDP DNS (ör. 77.88.8.8:1253)
        {
            let tx = tx.clone();
            let srv = self.udp_dns.clone();
            let q = query.clone();
            thread::spawn(move || {
                let res = query_udp_dns_a(&srv, &q, 750);
                let _ = tx.send(res);
            });
        }

        // Yarış 2: Hızlı Google / Quad9 UDP DNS (BTK engel IP'leri filtrelenir)
        {
            let tx = tx.clone();
            let q = query.clone();
            let skip = self.udp_dns == "8.8.8.8:53";
            thread::spawn(move || {
                let primary = if skip { "9.9.9.9:53" } else { "8.8.8.8:53" };
                let res = query_udp_dns_a(primary, &q, 650);
                let _ = tx.send(res);
            });
        }

        // Yarış 3: Şifreli DoH (dns.google / 1.1.1.1)
        {
            let tx = tx.clone();
            let agent = self.agent.clone();
            let ep = self.doh_endpoint.clone();
            let q = query.clone();
            thread::spawn(move || {
                let res = resolve_doh_wire(&agent, &ep, &q)
                    .map(|w| extract_a_records(&w))
                    .unwrap_or_default();
                let _ = tx.send(res);
            });
        }
        drop(tx);

        let mut ips = Vec::new();
        let deadline = Instant::now() + Duration::from_millis(2400);
        for _ in 0..3 {
            let rem = deadline.saturating_duration_since(Instant::now());
            if rem.is_zero() {
                break;
            }
            match rx.recv_timeout(rem) {
                Ok(found) if !found.is_empty() => {
                    ips = found;
                    break;
                }
                Ok(_) => continue,
                Err(_) => break,
            }
        }

        // Yedek DoH (hepsi boş dönerse)
        if ips.is_empty() {
            let backup = if self.doh_endpoint.contains("1.1.1.1") {
                "https://dns.google/dns-query"
            } else {
                "https://1.1.1.1/dns-query"
            };
            if let Ok(wire) = resolve_doh_wire(&self.agent, backup, &query) {
                ips = extract_a_records(&wire);
            }
        }

        if !ips.is_empty() {
            if let Ok(mut guard) = self.cache.lock() {
                if guard.len() > 1024 {
                    let now = Instant::now();
                    guard.retain(|_, v| v.expires_at > now);
                }
                guard.insert(
                    key,
                    CachedHostIps {
                        ips: ips.clone(),
                        expires_at: Instant::now() + Duration::from_secs(300),
                    },
                );
            }
        }

        ips
    }
}

pub struct DohServer {
    running: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
    #[allow(dead_code)]
    pub stats: Arc<DohStats>,
}

impl DohServer {
    pub fn start(listen_addr: String, endpoint: String) -> Result<Self, String> {
        let socket = UdpSocket::bind(&listen_addr)
            .map_err(|e| format!("DoH UDP bind hatası ({listen_addr}): {e}"))?;
        socket
            .set_read_timeout(Some(Duration::from_millis(250)))
            .map_err(|e| format!("DoH soket zaman aşımı hatası: {e}"))?;

        let running = Arc::new(AtomicBool::new(true));
        let stats = Arc::new(DohStats::new());
        let cache: Arc<Mutex<HashMap<Vec<u8>, CachedDns>>> = Arc::new(Mutex::new(HashMap::new()));

        let r_flag = Arc::clone(&running);
        let s_clone = Arc::clone(&stats);

        let handle = thread::Builder::new()
            .name("nopus-doh".into())
            .spawn(move || {
                let agent = build_http_agent(4);
                let mut buf = [0u8; 2048];
                while r_flag.load(Ordering::Relaxed) {
                    match socket.recv_from(&mut buf) {
                        Ok((len, peer)) => {
                            if len < 12 {
                                continue;
                            }
                            let query = buf[..len].to_vec();
                            s_clone.queries.fetch_add(1, Ordering::Relaxed);

                            let sock_clone = match socket.try_clone() {
                                Ok(s) => s,
                                Err(_) => continue,
                            };
                            let agent_clone = agent.clone();
                            let ep = endpoint.clone();
                            let cache_clone = Arc::clone(&cache);
                            let st = Arc::clone(&s_clone);

                            thread::spawn(move || {
                                let key = query[2..].to_vec();
                                if let Ok(mut guard) = cache_clone.lock() {
                                    if let Some(hit) = guard.get(&key) {
                                        if hit.expires_at > Instant::now()
                                            && hit.response.len() >= 2
                                        {
                                            let mut resp = hit.response.clone();
                                            resp[0] = query[0];
                                            resp[1] = query[1];
                                            let _ = sock_clone.send_to(&resp, peer);
                                            st.cache_hits.fetch_add(1, Ordering::Relaxed);
                                            return;
                                        }
                                    }
                                    if guard.len() > 512 {
                                        let now = Instant::now();
                                        guard.retain(|_, v| v.expires_at > now);
                                    }
                                }

                                match resolve_clean_wire_with_backup(&agent_clone, &ep, &query) {
                                    Ok(resp) => {
                                        let (_, poisoned) = parse_wire_ips(&resp);
                                        if poisoned {
                                            st.errors.fetch_add(1, Ordering::Relaxed);
                                            return;
                                        }
                                        let _ = sock_clone.send_to(&resp, peer);
                                        if let Ok(mut guard) = cache_clone.lock() {
                                            guard.insert(
                                                key,
                                                CachedDns {
                                                    response: resp,
                                                    expires_at: Instant::now()
                                                        + Duration::from_secs(120),
                                                },
                                            );
                                        }
                                    }
                                    Err(_) => {
                                        st.errors.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                            });
                        }
                        Err(ref e)
                            if e.kind() == std::io::ErrorKind::WouldBlock
                                || e.kind() == std::io::ErrorKind::TimedOut =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("DoH iş parçacığı hatası: {e}"))?;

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

impl Drop for DohServer {
    fn drop(&mut self) {
        self.stop();
    }
}
