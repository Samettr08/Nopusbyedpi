//! Doğrudan Rust ile yeniden yazılmış gelişmiş GoodbyeDPI-Turkey çekirdek motoru.
//! Gömülü WinDivert.dll dinamik olarak yüklenir ve WinDivert64.sys mevcutsa
//! sistem genelinde proxy gerektirmeden çalışır.

use std::collections::HashMap;
use std::ffi::{c_char, c_void, CString};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicIsize, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use libloading::{Library, Symbol};

use crate::branding::{EMBEDDED_WINDIVERT_DLL, EMBEDDED_WINDIVERT_SYS};
use crate::config::app_data_dir;
use crate::doh::{build_http_agent, resolve_doh_wire};
use crate::packet::{
    build_fake_tcp_packet, parse_ip_packet, parse_tls_client_hello_sni, recalc_checksums,
    split_tcp_packet, split_tls_record_payload, tamper_http_host_case, IpVersion, PROTO_TCP,
    PROTO_UDP, TCP_ACK, TCP_RST, TCP_SYN,
};
use crate::presets::{DnsMode, DpiConfig, TlsSplitMode};

const INVALID_HANDLE_VALUE: isize = -1;
const WINDIVERT_LAYER_NETWORK: u32 = 0;
const WINDIVERT_SHUTDOWN_BOTH: u32 = 3;

#[repr(C)]
#[derive(Copy, Clone)]
pub struct WinDivertAddress {
    pub timestamp: i64,
    pub bitfield: u32,
    pub reserved2: u32,
    pub data: [u64; 8],
}

impl Default for WinDivertAddress {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

impl WinDivertAddress {
    #[inline]
    pub fn outbound(&self) -> bool {
        (self.bitfield & (1u32 << 17)) != 0
    }

    #[inline]
    pub fn set_outbound(&mut self, val: bool) {
        if val {
            self.bitfield |= 1u32 << 17;
        } else {
            self.bitfield &= !(1u32 << 17);
        }
    }

    #[inline]
    pub fn mark_checksums_valid(&mut self, is_tcp: bool, is_udp: bool) {
        self.bitfield |= 1u32 << 21; // IPChecksum
        if is_tcp {
            self.bitfield |= 1u32 << 22;
        }
        if is_udp {
            self.bitfield |= 1u32 << 23;
        }
    }
}

type FnWinDivertOpen = unsafe extern "C" fn(*const c_char, u32, i16, u64) -> isize;
type FnWinDivertRecv =
    unsafe extern "C" fn(isize, *mut c_void, u32, *mut u32, *mut WinDivertAddress) -> i32;
type FnWinDivertSend =
    unsafe extern "C" fn(isize, *const c_void, u32, *mut u32, *const WinDivertAddress) -> i32;
type FnWinDivertShutdown = unsafe extern "C" fn(isize, u32) -> i32;
type FnWinDivertClose = unsafe extern "C" fn(isize) -> i32;

#[derive(Default)]
pub struct KernelStats {
    pub packets_processed: AtomicU64,
    pub tls_splits: AtomicU64,
    pub fake_packets_sent: AtomicU64,
    pub rst_dropped: AtomicU64,
    pub quic_dropped: AtomicU64,
    pub dns_handled: AtomicU64,
}

#[derive(Clone)]
struct TtlEntry {
    ttl: u8,
    seen_at: Instant,
}

#[derive(Clone)]
struct DnsRedirectEntry {
    orig_dst_v4: [u8; 4],
    orig_dst_port: u16,
    seen_at: Instant,
}

pub struct WinDivertEngine {
    running: Arc<AtomicBool>,
    raw_handle: Arc<AtomicIsize>,
    lib: Arc<Library>,
    worker: Option<JoinHandle<()>>,
    #[allow(dead_code)]
    pub stats: Arc<KernelStats>,
}

fn build_benign_fake_client_hello() -> Vec<u8> {
    let host = b"www.iana.org";
    let sni_entry_len = 3 + host.len();
    let sni_ext_len = 2 + sni_entry_len;
    let mut ext = Vec::new();
    ext.extend_from_slice(&0x0000u16.to_be_bytes());
    ext.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
    ext.extend_from_slice(&(sni_entry_len as u16).to_be_bytes());
    ext.push(0x00);
    ext.extend_from_slice(&(host.len() as u16).to_be_bytes());
    ext.extend_from_slice(host);

    let mut ch = Vec::with_capacity(96);
    ch.push(0x16);
    ch.extend_from_slice(&[0x03, 0x01]);
    let body_len = 4 + 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + ext.len();
    ch.extend_from_slice(&(body_len as u16).to_be_bytes());
    ch.push(0x01);
    let hs_len = body_len - 4;
    ch.push(((hs_len >> 16) & 0xFF) as u8);
    ch.push(((hs_len >> 8) & 0xFF) as u8);
    ch.push((hs_len & 0xFF) as u8);
    ch.extend_from_slice(&[0x03, 0x03]);
    ch.extend_from_slice(&[0x42; 32]);
    ch.push(0);
    ch.extend_from_slice(&2u16.to_be_bytes());
    ch.extend_from_slice(&[0x13, 0x01]);
    ch.push(1);
    ch.push(0);
    ch.extend_from_slice(&(ext.len() as u16).to_be_bytes());
    ch.extend_from_slice(&ext);
    ch
}

pub fn windivert_sys_available() -> Option<PathBuf> {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("WinDivert64.sys");
            if candidate.exists() {
                return Some(candidate);
            }
            if let Some(bytes) = EMBEDDED_WINDIVERT_SYS {
                if std::fs::write(&candidate, bytes).is_ok() {
                    return Some(candidate);
                }
            }
        }
    }
    let data_candidate = app_data_dir().join("driver").join("WinDivert64.sys");
    if data_candidate.exists() {
        return Some(data_candidate);
    }
    None
}

fn ensure_windivert_dll_beside_sys(sys_path: &Path) -> Result<PathBuf, String> {
    let dir = sys_path.parent().ok_or("Geçersiz WinDivert yolu")?;
    let dll_path = dir.join("WinDivert.dll");
    if !dll_path.exists() {
        std::fs::write(&dll_path, EMBEDDED_WINDIVERT_DLL)
            .map_err(|e| format!("WinDivert.dll yazılamadı: {e}"))?;
    }
    Ok(dll_path)
}

fn build_filter_string(cfg: &DpiConfig) -> String {
    let local_v4_dst = "(ip.DstAddr < 127.0.0.1 or ip.DstAddr > 127.255.255.255) and \
        (ip.DstAddr < 10.0.0.0 or ip.DstAddr > 10.255.255.255) and \
        (ip.DstAddr < 192.168.0.0 or ip.DstAddr > 192.168.255.255) and \
        (ip.DstAddr < 172.16.0.0 or ip.DstAddr > 172.31.255.255) and \
        (ip.DstAddr < 169.254.0.0 or ip.DstAddr > 169.254.255.255)";
    let local_v4_src = "(ip.SrcAddr < 127.0.0.1 or ip.SrcAddr > 127.255.255.255) and \
        (ip.SrcAddr < 10.0.0.0 or ip.SrcAddr > 10.255.255.255) and \
        (ip.SrcAddr < 192.168.0.0 or ip.SrcAddr > 192.168.255.255) and \
        (ip.SrcAddr < 172.16.0.0 or ip.SrcAddr > 172.31.255.255) and \
        (ip.SrcAddr < 169.254.0.0 or ip.SrcAddr > 169.254.255.255)";

    let mut clauses = Vec::new();
    clauses.push(format!(
        "(tcp and !impostor and !loopback and ((\
            outbound and (tcp.DstPort == 80 or tcp.DstPort == 443) and tcp.Ack and tcp.PayloadLength > 0 and ({local_v4_dst} or ipv6)\
        ) or (\
            inbound and (tcp.SrcPort == 80 or tcp.SrcPort == 443) and ((tcp.Syn and tcp.Ack) or tcp.Rst) and ({local_v4_src} or ipv6)\
        )))"
    ));

    if cfg.block_quic {
        clauses.push(
            "(outbound and !impostor and !loopback and udp and udp.DstPort == 443 and udp.PayloadLength >= 1200 and udp.Payload[0] >= 0xC0)"
                .to_string(),
        );
    }

    match cfg.dns_mode {
        DnsMode::BuiltInDoH => {
            clauses.push(
                "(outbound and !impostor and !loopback and udp and udp.DstPort == 53)".to_string(),
            );
        }
        DnsMode::TurkeyYandex1253 | DnsMode::CustomUdp => {
            let dns_port = if cfg.dns_mode == DnsMode::TurkeyYandex1253 {
                1253
            } else {
                cfg.custom_dns_port
            };
            clauses.push(format!(
                "(udp and !impostor and !loopback and ((outbound and udp.DstPort == 53) or (inbound and udp.SrcPort == {dns_port})))"
            ));
        }
        DnsMode::Disabled => {}
    }

    clauses.join(" or ")
}

impl WinDivertEngine {
    pub fn start(cfg: DpiConfig) -> Result<Self, String> {
        let sys_path = windivert_sys_available().ok_or("WinDivert64.sys bulunamadı")?;
        let dll_path = ensure_windivert_dll_beside_sys(&sys_path)?;

        let lib = unsafe { Library::new(&dll_path) }
            .map_err(|e| format!("WinDivert.dll yüklenemedi: {e}"))?;
        let lib = Arc::new(lib);

        let fn_open: Symbol<FnWinDivertOpen> = unsafe { lib.get(b"WinDivertOpen\0") }
            .map_err(|e| format!("WinDivertOpen bulunamadı: {e}"))?;

        let filter = build_filter_string(&cfg);
        let c_filter = CString::new(filter).map_err(|e| format!("Filtre hatası: {e}"))?;
        let handle = unsafe { fn_open(c_filter.as_ptr(), WINDIVERT_LAYER_NETWORK, 0, 0) };
        if handle == 0 || handle == INVALID_HANDLE_VALUE {
            let err = std::io::Error::last_os_error();
            return Err(format!("WinDivert açılamadı: {err}"));
        }

        let running = Arc::new(AtomicBool::new(true));
        let raw_handle = Arc::new(AtomicIsize::new(handle));
        let stats = Arc::new(KernelStats::default());

        let r_flag = Arc::clone(&running);
        let h_clone = Arc::clone(&raw_handle);
        let s_clone = Arc::clone(&stats);
        let lib_worker = Arc::clone(&lib);

        let worker = thread::Builder::new()
            .name("nopus-windivert".into())
            .spawn(move || {
                run_packet_loop(handle, lib_worker, cfg, r_flag, s_clone);
                h_clone.store(0, Ordering::Release);
            })
            .map_err(|e| {
                if let Ok(fn_close) = unsafe { lib.get::<FnWinDivertClose>(b"WinDivertClose\0") } {
                    unsafe {
                        fn_close(handle);
                    }
                }
                format!("WinDivert iş parçacığı hatası: {e}")
            })?;

        Ok(Self {
            running,
            raw_handle,
            lib,
            worker: Some(worker),
            stats,
        })
    }

    pub fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        let raw = self.raw_handle.load(Ordering::Acquire);
        if raw != 0 {
            if let Ok(fn_shutdown) =
                unsafe { self.lib.get::<FnWinDivertShutdown>(b"WinDivertShutdown\0") }
            {
                unsafe {
                    fn_shutdown(raw, WINDIVERT_SHUTDOWN_BOTH);
                }
            }
        }
        if let Some(h) = self.worker.take() {
            let _ = h.join();
        }
        uninstall_windivert_service();
    }
}

impl Drop for WinDivertEngine {
    fn drop(&mut self) {
        self.stop();
    }
}

fn uninstall_windivert_service() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::System::Services::{
            CloseServiceHandle, ControlService, OpenSCManagerA, OpenServiceA,
            SC_MANAGER_ALL_ACCESS, SERVICE_CONTROL_STOP, SERVICE_STATUS,
        };
        let mgr = OpenSCManagerA(std::ptr::null(), std::ptr::null(), SC_MANAGER_ALL_ACCESS);
        if !mgr.is_null() {
            let svc = OpenServiceA(mgr, b"WinDivert\0".as_ptr(), SC_MANAGER_ALL_ACCESS);
            if !svc.is_null() {
                let mut st: SERVICE_STATUS = std::mem::zeroed();
                ControlService(svc, SERVICE_CONTROL_STOP, &mut st);
                CloseServiceHandle(svc);
            }
            CloseServiceHandle(mgr);
        }
    }
}

fn estimate_hop_distance(ttl: u8) -> u8 {
    let init: u8 = if ttl <= 64 {
        64
    } else if ttl <= 128 {
        128
    } else {
        255
    };
    init.saturating_sub(ttl)
}

fn send_packet(fn_send: FnWinDivertSend, handle: isize, data: &[u8], addr: &WinDivertAddress) {
    let mut sent = 0u32;
    unsafe {
        fn_send(
            handle,
            data.as_ptr() as *const c_void,
            data.len() as u32,
            &mut sent,
            addr,
        );
    }
}

fn run_packet_loop(
    handle: isize,
    lib: Arc<Library>,
    cfg: DpiConfig,
    running: Arc<AtomicBool>,
    stats: Arc<KernelStats>,
) {
    let fn_recv: FnWinDivertRecv = match unsafe { lib.get::<FnWinDivertRecv>(b"WinDivertRecv\0") } {
        Ok(s) => *s,
        Err(_) => return,
    };
    let fn_send: FnWinDivertSend = match unsafe { lib.get::<FnWinDivertSend>(b"WinDivertSend\0") } {
        Ok(s) => *s,
        Err(_) => return,
    };
    let fn_close: Option<FnWinDivertClose> =
        unsafe { lib.get::<FnWinDivertClose>(b"WinDivertClose\0") }.ok().map(|s| *s);

    let mut buf = vec![0u8; 65536];
    let fake_ch = build_benign_fake_client_hello();
    let mut ttl_map: HashMap<(u16, u16), TtlEntry> = HashMap::new();
    let mut dns_map: HashMap<(u16, u16), DnsRedirectEntry> = HashMap::new();
    let doh_agent = build_http_agent(3);

    let target_dns_ip: Ipv4Addr = if cfg.dns_mode == DnsMode::TurkeyYandex1253 {
        Ipv4Addr::new(77, 88, 8, 8)
    } else {
        cfg.custom_dns_v4
            .parse()
            .unwrap_or(Ipv4Addr::new(77, 88, 8, 8))
    };
    let target_dns_port: u16 = if cfg.dns_mode == DnsMode::TurkeyYandex1253 {
        1253
    } else {
        cfg.custom_dns_port
    };

    while running.load(Ordering::Relaxed) {
        let mut recv_len = 0u32;
        let mut addr = WinDivertAddress::default();
        let ok = unsafe {
            fn_recv(
                handle,
                buf.as_mut_ptr() as *mut c_void,
                buf.len() as u32,
                &mut recv_len,
                &mut addr,
            ) != 0
        };
        if !ok || !running.load(Ordering::Relaxed) {
            break;
        }
        let raw = &buf[..recv_len as usize];
        stats.packets_processed.fetch_add(1, Ordering::Relaxed);

        let Some(parsed) = parse_ip_packet(raw) else {
            send_packet(fn_send, handle, raw, &addr);
            continue;
        };

        // 1. QUIC UDP/443 engelleme
        if addr.outbound()
            && cfg.block_quic
            && parsed.l4_proto == PROTO_UDP
            && parsed.dst_port == 443
            && parsed.payload_len >= 1200
        {
            stats.quic_dropped.fetch_add(1, Ordering::Relaxed);
            continue;
        }

        // 2. UDP DNS Yönlendirme / Dahili DoH
        if parsed.l4_proto == PROTO_UDP
            && parsed.version == IpVersion::V4
            && cfg.dns_mode != DnsMode::Disabled
        {
            if addr.outbound() && parsed.dst_port == 53 && parsed.payload_len >= 12 {
                stats.dns_handled.fetch_add(1, Ordering::Relaxed);
                if cfg.dns_mode == DnsMode::BuiltInDoH {
                    let dns_q =
                        &raw[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];
                    let orig_hdr = &raw[..parsed.payload_offset];
                    let mut reply_addr = addr;
                    reply_addr.set_outbound(false);
                    reply_addr.mark_checksums_valid(false, true);
                    if let Ok(dns_resp) = resolve_doh_wire(&doh_agent, &cfg.doh_endpoint, dns_q) {
                        if let Some(reply_pkt) = build_udp_reply_v4(orig_hdr, &dns_resp) {
                            send_packet(fn_send, handle, &reply_pkt, &reply_addr);
                            continue;
                        }
                    }
                    send_packet(fn_send, handle, raw, &addr);
                    continue;
                } else {
                    let txid = u16::from_be_bytes([
                        raw[parsed.payload_offset],
                        raw[parsed.payload_offset + 1],
                    ]);
                    let mut orig_dst = [0u8; 4];
                    orig_dst.copy_from_slice(&raw[16..20]);
                    dns_map.insert(
                        (parsed.src_port, txid),
                        DnsRedirectEntry {
                            orig_dst_v4: orig_dst,
                            orig_dst_port: parsed.dst_port,
                            seen_at: Instant::now(),
                        },
                    );
                    if dns_map.len() > 1024 {
                        let cutoff = Instant::now() - Duration::from_secs(15);
                        dns_map.retain(|_, v| v.seen_at > cutoff);
                    }
                    let mut mod_pkt = raw.to_vec();
                    mod_pkt[16..20].copy_from_slice(&target_dns_ip.octets());
                    let ihl = parsed.ip_header_len;
                    mod_pkt[ihl + 2..ihl + 4].copy_from_slice(&target_dns_port.to_be_bytes());
                    recalc_checksums(&mut mod_pkt);
                    let mut mod_addr = addr;
                    mod_addr.mark_checksums_valid(false, true);
                    send_packet(fn_send, handle, &mod_pkt, &mod_addr);
                    continue;
                }
            } else if !addr.outbound()
                && parsed.src_port == target_dns_port
                && parsed.payload_len >= 12
            {
                let txid = u16::from_be_bytes([
                    raw[parsed.payload_offset],
                    raw[parsed.payload_offset + 1],
                ]);
                if let Some(entry) = dns_map.remove(&(parsed.dst_port, txid)) {
                    let mut mod_pkt = raw.to_vec();
                    mod_pkt[12..16].copy_from_slice(&entry.orig_dst_v4);
                    let ihl = parsed.ip_header_len;
                    mod_pkt[ihl..ihl + 2].copy_from_slice(&entry.orig_dst_port.to_be_bytes());
                    recalc_checksums(&mut mod_pkt);
                    let mut mod_addr = addr;
                    mod_addr.mark_checksums_valid(false, true);
                    send_packet(fn_send, handle, &mod_pkt, &mod_addr);
                    continue;
                }
            }
        }

        // 3. Inbound SYN-ACK TTL Takibi ve Pasif DPI RST Engelleme
        if !addr.outbound() && parsed.l4_proto == PROTO_TCP {
            if (parsed.tcp_flags & TCP_RST) != 0 && cfg.drop_passive_rst {
                if parsed.version == IpVersion::V6 || parsed.ip_id <= 0x000F {
                    stats.rst_dropped.fetch_add(1, Ordering::Relaxed);
                    continue;
                }
            }
            if (parsed.tcp_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK) {
                ttl_map.insert(
                    (parsed.src_port, parsed.dst_port),
                    TtlEntry {
                        ttl: parsed.ttl,
                        seen_at: Instant::now(),
                    },
                );
                if ttl_map.len() > 2048 {
                    let cutoff = Instant::now() - Duration::from_secs(60);
                    ttl_map.retain(|_, v| v.seen_at > cutoff);
                }
            }
            send_packet(fn_send, handle, raw, &addr);
            continue;
        }

        // 4. Outbound HTTP (80) ve HTTPS (443) DPI Atlatma
        if addr.outbound() && parsed.l4_proto == PROTO_TCP && parsed.payload_len > 0 {
            let payload = &raw[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];

            if parsed.dst_port == 80 {
                let mut mod_pkt = raw.to_vec();
                let mut changed = false;
                if cfg.http_host_case {
                    let pslice =
                        &mut mod_pkt[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];
                    if tamper_http_host_case(pslice) {
                        recalc_checksums(&mut mod_pkt);
                        changed = true;
                    }
                }
                let frag = (cfg.http_frag_size as usize).max(2);
                if parsed.payload_len > frag + 2 {
                    if let Some((s1, s2)) =
                        split_tcp_packet(&mod_pkt, frag, false, cfg.tcp_window_clamp)
                    {
                        let mut mod_addr = addr;
                        mod_addr.mark_checksums_valid(true, false);
                        send_packet(fn_send, handle, &s1, &mod_addr);
                        send_packet(fn_send, handle, &s2, &mod_addr);
                        stats.tls_splits.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }
                }
                if changed {
                    let mut mod_addr = addr;
                    mod_addr.mark_checksums_valid(true, false);
                    send_packet(fn_send, handle, &mod_pkt, &mod_addr);
                    continue;
                }
            }

            if parsed.dst_port == 443 {
                if let Some(sni) = parse_tls_client_hello_sni(payload) {
                    if !cfg.blacklist_domains.is_empty()
                        && !cfg.blacklist_domains.iter().any(|d| {
                            sni.hostname.eq_ignore_ascii_case(d)
                                || sni.hostname.ends_with(&format!(".{d}"))
                        })
                    {
                        send_packet(fn_send, handle, raw, &addr);
                        continue;
                    }

                    let mut eff_ttl = cfg.fake_ttl;
                    if cfg.auto_ttl {
                        if let Some(entry) = ttl_map.get(&(parsed.dst_port, parsed.src_port)) {
                            let nhops = estimate_hop_distance(entry.ttl);
                            if nhops > 2 {
                                eff_ttl = (nhops - 2).clamp(1, 6);
                            }
                        }
                    }

                    if eff_ttl > 0 && cfg.fake_resend > 0 {
                        for _ in 0..cfg.fake_resend {
                            if let Some(fake) = build_fake_tcp_packet(
                                raw,
                                eff_ttl,
                                cfg.wrong_checksum,
                                cfg.wrong_seq,
                                &fake_ch,
                            ) {
                                let mut fake_addr = addr;
                                fake_addr.mark_checksums_valid(true, false);
                                send_packet(fn_send, handle, &fake, &fake_addr);
                                stats.fake_packets_sent.fetch_add(1, Ordering::Relaxed);
                            }
                        }
                    }

                    let mut work_pkt = raw.to_vec();
                    let mut split_at = match cfg.tls_split_mode {
                        TlsSplitMode::OneByteSplit => 1,
                        TlsSplitMode::TwoByteAndSni | TlsSplitMode::OobAndEarlySplit => 2,
                        _ if cfg.frag_by_sni => {
                            (sni.sni_offset + sni.sni_len / 2).clamp(2, payload.len() - 1)
                        }
                        _ => (cfg.https_frag_size as usize).clamp(2, payload.len() - 1),
                    };

                    if cfg.tls_split_mode == TlsSplitMode::RecordSplit {
                        let body_split = split_at.saturating_sub(5).max(8);
                        if let Some(new_payload) = split_tls_record_payload(payload, body_split) {
                            let mut rebuilt =
                                Vec::with_capacity(parsed.payload_offset + new_payload.len());
                            rebuilt.extend_from_slice(&raw[..parsed.payload_offset]);
                            rebuilt.extend_from_slice(&new_payload);
                            if parsed.version == IpVersion::V4 {
                                let tlen = rebuilt.len() as u16;
                                rebuilt[2..4].copy_from_slice(&tlen.to_be_bytes());
                            } else {
                                let plen = (rebuilt.len() - 40) as u16;
                                rebuilt[4..6].copy_from_slice(&plen.to_be_bytes());
                            }
                            recalc_checksums(&mut rebuilt);
                            work_pkt = rebuilt;
                            split_at = (5 + body_split).clamp(2, new_payload.len() - 1);
                        }
                    }

                    let reverse = matches!(
                        cfg.tls_split_mode,
                        TlsSplitMode::ReverseFrag | TlsSplitMode::UltraDisorder
                    );
                    if cfg.tls_split_mode != TlsSplitMode::None {
                        if let Some((seg1, seg2)) =
                            split_tcp_packet(&work_pkt, split_at, reverse, cfg.tcp_window_clamp)
                        {
                            let mut mod_addr = addr;
                            mod_addr.mark_checksums_valid(true, false);
                            send_packet(fn_send, handle, &seg1, &mod_addr);
                            send_packet(fn_send, handle, &seg2, &mod_addr);
                            stats.tls_splits.fetch_add(1, Ordering::Relaxed);
                            continue;
                        }
                    }
                }
            }
        }

        send_packet(fn_send, handle, raw, &addr);
    }

    if let Some(close_fn) = fn_close {
        unsafe {
            close_fn(handle);
        }
    }
}

fn build_udp_reply_v4(orig_headers: &[u8], dns_payload: &[u8]) -> Option<Vec<u8>> {
    if orig_headers.len() < 28 {
        return None;
    }
    let ihl = ((orig_headers[0] & 0x0F) as usize) * 4;
    if orig_headers.len() < ihl + 8 {
        return None;
    }
    let total_len = (ihl + 8 + dns_payload.len()) as u16;
    let mut pkt = Vec::with_capacity(total_len as usize);
    pkt.extend_from_slice(&orig_headers[..ihl + 8]);
    pkt.extend_from_slice(dns_payload);

    pkt[12..16].copy_from_slice(&orig_headers[16..20]);
    pkt[16..20].copy_from_slice(&orig_headers[12..16]);
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[8] = 64;

    pkt[ihl..ihl + 2].copy_from_slice(&orig_headers[ihl + 2..ihl + 4]);
    pkt[ihl + 2..ihl + 4].copy_from_slice(&orig_headers[ihl..ihl + 2]);
    let udp_len = (8 + dns_payload.len()) as u16;
    pkt[ihl + 4..ihl + 6].copy_from_slice(&udp_len.to_be_bytes());

    recalc_checksums(&mut pkt);
    Some(pkt)
}
