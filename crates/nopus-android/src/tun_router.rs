use std::collections::{HashMap, VecDeque};
use std::io::{self, Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream, UdpSocket};
use std::os::unix::io::{FromRawFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex, RwLock};
use std::thread;
use std::time::{Duration, Instant as StdInstant};

use nopus_core::doh::{is_poisoned_btk_ip, CleanDnsResolver};
use nopus_core::packet::{
    parse_ip_packet, recalc_checksums, tamper_http_host_case, IpVersion, ParsedPacket, PROTO_TCP,
    PROTO_UDP, TCP_ACK, TCP_RST, TCP_SYN,
};
use nopus_core::presets::DpiConfig;
use nopus_core::tls_split::send_tls_with_dpi;
use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet};
use smoltcp::socket::tcp::{self, SocketBuffer, State as TcpState};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address};

use crate::protect_raw_fd;
use crate::tun_device::VirtualTunDevice;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct FlowKey {
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
}

struct FlowEntry {
    handle: SocketHandle,
    up_tx: Option<mpsc::SyncSender<Vec<u8>>>,
    rx_pending: Option<Vec<u8>>,
    down_rx: mpsc::Receiver<Vec<u8>>,
    down_closed: Arc<AtomicBool>,
    down_eof: bool,
    tx_tail: Vec<u8>,
    tx_tail_off: usize,
    handshake_sent: bool,
    last_activity: StdInstant,
}

struct UdpNatEntry {
    socket: UdpSocket,
    last_activity: Arc<Mutex<StdInstant>>,
}

#[derive(Clone)]
struct WakePipe {
    wr_fd: RawFd,
}

impl WakePipe {
    fn wake(&self) {
        let b = [1u8];
        unsafe {
            let _ = libc::write(self.wr_fd, b.as_ptr() as *const libc::c_void, 1);
        }
    }
}

fn create_tun_interface(device: &mut VirtualTunDevice) -> Interface {
    let mut iface_cfg = IfaceConfig::new(HardwareAddress::Ip);
    iface_cfg.random_seed = 0x4E4F_5055_535F_3131;
    let mut iface = Interface::new(iface_cfg, device, smol_now());
    iface.set_any_ip(true);
    iface.update_ip_addrs(|addrs| {
        // smoltcp ağ geçidi 10.10.10.1/24 olmalı; telefon TUN istemcisi 10.10.10.2.
        let _ = addrs.push(IpCidr::new(
            IpAddress::Ipv4(Ipv4Address::new(10, 10, 10, 1)),
            24,
        ));
    });
    let _ = iface
        .routes_mut()
        .add_default_ipv4_route(Ipv4Address::new(10, 10, 10, 1));
    iface
}

pub fn run_tun_loop(
    tun_fd: RawFd,
    pipe_rd: RawFd,
    pipe_wr: RawFd,
    running: Arc<AtomicBool>,
    cfg_lock: Arc<RwLock<DpiConfig>>,
    resolver: CleanDnsResolver,
) {
    set_nonblocking(tun_fd);
    set_nonblocking(pipe_rd);
    set_nonblocking(pipe_wr);
    let wake = WakePipe { wr_fd: pipe_wr };

    let mut device = VirtualTunDevice::new(1500);
    let mut iface = create_tun_interface(&mut device);

    let mut sockets = SocketSet::new(Vec::new());
    let mut flows: HashMap<FlowKey, FlowEntry> = HashMap::new();
    let mut udp_nat: HashMap<FlowKey, UdpNatEntry> = HashMap::new();
    let outbound_pkts: Arc<Mutex<VecDeque<Vec<u8>>>> =
        Arc::new(Mutex::new(VecDeque::with_capacity(64)));

    let mut pkt_buf = [0u8; 4096];
    let mut last_gc = StdInstant::now();

    while running.load(Ordering::Relaxed) {
        for _ in 0..64 {
            let n = unsafe {
                libc::read(
                    tun_fd,
                    pkt_buf.as_mut_ptr() as *mut libc::c_void,
                    pkt_buf.len(),
                )
            };
            if n <= 0 {
                break;
            }
            let raw = &pkt_buf[..n as usize];
            handle_tun_rx_packet(
                raw,
                &mut device,
                &mut iface,
                &mut sockets,
                &mut flows,
                &mut udp_nat,
                &running,
                &cfg_lock,
                &resolver,
                &outbound_pkts,
                &wake,
            );
        }

        let now = smol_now();
        iface.poll(now, &mut device, &mut sockets);
        pump_tcp_flows(&mut sockets, &mut flows);
        let _ = iface.poll(now, &mut device, &mut sockets);

        while let Some(tx_pkt) = device.tx_queue.pop_front() {
            write_tun(tun_fd, &tx_pkt);
        }
        if let Ok(mut guard) = outbound_pkts.lock() {
            while let Some(pkt) = guard.pop_front() {
                write_tun(tun_fd, &pkt);
            }
        }

        if last_gc.elapsed() >= Duration::from_secs(5) {
            last_gc = StdInstant::now();
            let now_std = StdInstant::now();
            udp_nat.retain(|_, entry| {
                entry
                    .last_activity
                    .lock()
                    .map(|t| now_std.duration_since(*t) < Duration::from_secs(90))
                    .unwrap_or(false)
            });
            flows.retain(|_, flow| {
                let sock = sockets.get_mut::<tcp::Socket>(flow.handle);
                let idle = now_std.duration_since(flow.last_activity);
                let stale_timewait = sock.state() == TcpState::TimeWait && idle > Duration::from_secs(2);
                let stale_dead = !sock.is_active() && idle > Duration::from_secs(4);
                if stale_timewait || stale_dead {
                    sockets.remove(flow.handle);
                    false
                } else {
                    true
                }
            });
        }

        if !running.load(Ordering::Relaxed) {
            break;
        }

        let mut drain = [0u8; 64];
        while unsafe { libc::read(pipe_rd, drain.as_mut_ptr() as *mut libc::c_void, drain.len()) }
            > 0
        {}

        let timeout_ms = iface
            .poll_delay(smol_now(), &sockets)
            .map(|d| (d.total_millis() as i32).clamp(2, 250))
            .unwrap_or(250);

        let mut pfd = [
            libc::pollfd {
                fd: tun_fd,
                events: libc::POLLIN,
                revents: 0,
            },
            libc::pollfd {
                fd: pipe_rd,
                events: libc::POLLIN,
                revents: 0,
            },
        ];
        unsafe {
            let _ = libc::poll(pfd.as_mut_ptr(), 2, timeout_ms);
        }
    }

    for (_, flow) in flows.drain() {
        let _ = sockets.remove(flow.handle);
    }
    udp_nat.clear();
}

#[allow(clippy::too_many_arguments)]
fn handle_tun_rx_packet(
    raw: &[u8],
    device: &mut VirtualTunDevice,
    iface: &mut Interface,
    sockets: &mut SocketSet<'_>,
    flows: &mut HashMap<FlowKey, FlowEntry>,
    udp_nat: &mut HashMap<FlowKey, UdpNatEntry>,
    running: &Arc<AtomicBool>,
    cfg_lock: &Arc<RwLock<DpiConfig>>,
    resolver: &CleanDnsResolver,
    outbound_pkts: &Arc<Mutex<VecDeque<Vec<u8>>>>,
    wake: &WakePipe,
) {
    let Some(parsed) = parse_ip_packet(raw) else {
        return;
    };
    if parsed.version != IpVersion::V4 {
        return;
    }
    let src_ip = Ipv4Addr::new(raw[12], raw[13], raw[14], raw[15]);
    let dst_ip = Ipv4Addr::new(raw[16], raw[17], raw[18], raw[19]);
    let key = FlowKey {
        src_ip,
        src_port: parsed.src_port,
        dst_ip,
        dst_port: parsed.dst_port,
    };

    if parsed.l4_proto == PROTO_UDP {
        let payload = &raw[parsed.payload_offset..parsed.payload_offset + parsed.payload_len];
        if parsed.dst_port == 53 {
            let res = resolver.clone();
            let q = payload.to_vec();
            let out = Arc::clone(outbound_pkts);
            let wk = wake.clone();
            thread::spawn(move || {
                if let Ok(ans) = res.resolve_wire_packet_ipv4_only(&q) {
                    let pkt = build_ipv4_udp_packet(dst_ip, 53, src_ip, key.src_port, &ans);
                    if let Ok(mut guard) = out.lock() {
                        guard.push_back(pkt);
                    }
                    wk.wake();
                }
            });
            return;
        }

        if parsed.dst_port == 443 {
            let block_quic = cfg_lock.read().map(|c| c.block_quic).unwrap_or(true);
            if block_quic {
                return;
            }
        }

        let target = SocketAddr::new(IpAddr::V4(dst_ip), parsed.dst_port);
        if let Some(entry) = udp_nat.get_mut(&key) {
            if let Ok(mut t) = entry.last_activity.lock() {
                *t = StdInstant::now();
            }
            let _ = entry.socket.send_to(payload, target);
        } else if let Ok(sock) = create_protected_udp_socket() {
            let _ = sock.set_read_timeout(Some(Duration::from_secs(2)));
            let _ = sock.send_to(payload, target);
            let last_act = Arc::new(Mutex::new(StdInstant::now()));
            if let Ok(rx_sock) = sock.try_clone() {
                let out = Arc::clone(outbound_pkts);
                let wk = wake.clone();
                let r_flag = Arc::clone(running);
                let act_c = Arc::clone(&last_act);
                thread::spawn(move || {
                    let mut buf = [0u8; 4096];
                    while r_flag.load(Ordering::Relaxed) {
                        match rx_sock.recv_from(&mut buf) {
                            Ok((rn, _)) => {
                                if let Ok(mut t) = act_c.lock() {
                                    *t = StdInstant::now();
                                }
                                let reply = build_ipv4_udp_packet(
                                    key.dst_ip,
                                    key.dst_port,
                                    key.src_ip,
                                    key.src_port,
                                    &buf[..rn],
                                );
                                if let Ok(mut guard) = out.lock() {
                                    guard.push_back(reply);
                                }
                                wk.wake();
                            }
                            Err(ref e)
                                if e.kind() == io::ErrorKind::WouldBlock
                                    || e.kind() == io::ErrorKind::TimedOut =>
                            {
                                let expired = act_c
                                    .lock()
                                    .map(|t| t.elapsed() >= Duration::from_secs(90))
                                    .unwrap_or(true);
                                if expired {
                                    break;
                                }
                            }
                            Err(_) => break,
                        }
                    }
                });
            }
            udp_nat.insert(
                key,
                UdpNatEntry {
                    socket: sock,
                    last_activity: last_act,
                },
            );
        }
        return;
    }

    if parsed.l4_proto == PROTO_TCP {
        if dst_ip == Ipv4Addr::new(10, 10, 10, 1) {
            if (parsed.tcp_flags & TCP_SYN) != 0 && (parsed.tcp_flags & TCP_ACK) == 0 {
                let rst = build_ipv4_tcp_rst_ack(raw, &parsed, src_ip, dst_ip);
                if let Ok(mut guard) = outbound_pkts.lock() {
                    guard.push_back(rst);
                }
                wake.wake();
            }
            return;
        }
        if is_poisoned_btk_ip(dst_ip) {
            return;
        }
        let is_syn_only = (parsed.tcp_flags & TCP_SYN) != 0 && (parsed.tcp_flags & TCP_ACK) == 0;
        if is_syn_only {
            if let Some(existing) = flows.get(&key) {
                let st = sockets.get::<tcp::Socket>(existing.handle).state();
                if matches!(
                    st,
                    TcpState::Closed | TcpState::TimeWait | TcpState::Closing | TcpState::FinWait2
                ) {
                    if let Some(old) = flows.remove(&key) {
                        sockets.remove(old.handle);
                    }
                }
            }
        }
        if is_syn_only && !flows.contains_key(&key) {
            let rx_buf = SocketBuffer::new(vec![0u8; 65536]);
            let tx_buf = SocketBuffer::new(vec![0u8; 65536]);
            let mut tcp_sock = tcp::Socket::new(rx_buf, tx_buf);
            tcp_sock.set_nagle_enabled(false);
            let listen_ep = IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(dst_ip)),
                port: parsed.dst_port,
            };
            if tcp_sock.listen(listen_ep).is_err() {
                return;
            }
            let handle = sockets.add(tcp_sock);

            let (up_tx, up_rx) = mpsc::sync_channel::<Vec<u8>>(64);
            let (down_tx, down_rx) = mpsc::sync_channel::<Vec<u8>>(16);
            let down_closed = Arc::new(AtomicBool::new(false));
            spawn_upstream_tcp_worker(
                key,
                up_rx,
                down_tx,
                Arc::clone(&down_closed),
                Arc::clone(cfg_lock),
                wake.clone(),
            );

            flows.insert(
                key,
                FlowEntry {
                    handle,
                    up_tx: Some(up_tx),
                    rx_pending: None,
                    down_rx,
                    down_closed,
                    down_eof: false,
                    tx_tail: Vec::new(),
                    tx_tail_off: 0,
                    handshake_sent: false,
                    last_activity: StdInstant::now(),
                },
            );

            device.rx_queue.push_back(raw.to_vec());
            iface.poll(smol_now(), device, sockets);
            return;
        }

        if flows.contains_key(&key) {
            device.rx_queue.push_back(raw.to_vec());
        }
    }
}

fn pump_tcp_flows(sockets: &mut SocketSet<'_>, flows: &mut HashMap<FlowKey, FlowEntry>) {
    let mut to_remove = Vec::new();
    let mut buf = [0u8; 32768];

    for (key, flow) in flows.iter_mut() {
        let sock = sockets.get_mut::<tcp::Socket>(flow.handle);

        if let Some(pending) = flow.rx_pending.take() {
            if let Some(ref tx) = flow.up_tx {
                match tx.try_send(pending) {
                    Ok(()) => flow.last_activity = StdInstant::now(),
                    Err(mpsc::TrySendError::Full(p)) => flow.rx_pending = Some(p),
                    Err(mpsc::TrySendError::Disconnected(_)) => {
                        flow.up_tx.take();
                        sock.abort();
                    }
                }
            }
        }

        while flow.rx_pending.is_none() && sock.can_recv() {
            match sock.recv_slice(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    flow.last_activity = StdInstant::now();
                    flow.handshake_sent = true;
                    if let Some(ref tx) = flow.up_tx {
                        match tx.try_send(buf[..n].to_vec()) {
                            Ok(()) => {}
                            Err(mpsc::TrySendError::Full(p)) => {
                                flow.rx_pending = Some(p);
                                break;
                            }
                            Err(mpsc::TrySendError::Disconnected(_)) => {
                                sock.abort();
                                break;
                            }
                        }
                    }
                }
                Err(_) => break,
            }
        }

        if flow.handshake_sent && flow.rx_pending.is_none() && !sock.may_recv() {
            flow.up_tx.take();
        }

        while sock.can_send() {
            if flow.tx_tail_off < flow.tx_tail.len() {
                match sock.send_slice(&flow.tx_tail[flow.tx_tail_off..]) {
                    Ok(0) => break,
                    Ok(sent) => {
                        flow.tx_tail_off += sent;
                        flow.last_activity = StdInstant::now();
                        if flow.tx_tail_off >= flow.tx_tail.len() {
                            flow.tx_tail.clear();
                            flow.tx_tail_off = 0;
                        }
                    }
                    Err(_) => break,
                }
            } else {
                let avail = sock.send_capacity().saturating_sub(sock.send_queue());
                if avail < 1024 {
                    break;
                }
                match flow.down_rx.try_recv() {
                    Ok(chunk) => {
                        if chunk.is_empty() {
                            continue;
                        }
                        match sock.send_slice(&chunk) {
                            Ok(sent) if sent < chunk.len() => {
                                flow.tx_tail = chunk;
                                flow.tx_tail_off = sent;
                                flow.last_activity = StdInstant::now();
                            }
                            Ok(_) => {
                                flow.last_activity = StdInstant::now();
                            }
                            Err(_) => break,
                        }
                    }
                    Err(mpsc::TryRecvError::Empty) => break,
                    Err(mpsc::TryRecvError::Disconnected) => {
                        flow.down_eof = true;
                        break;
                    }
                }
            }
        }

        if !flow.down_eof
            && flow.down_closed.load(Ordering::Relaxed)
            && flow.tx_tail_off >= flow.tx_tail.len()
            && sock.may_send()
        {
            match flow.down_rx.try_recv() {
                Ok(chunk) if !chunk.is_empty() => {
                    flow.tx_tail = chunk;
                    flow.tx_tail_off = 0;
                }
                Ok(_) => {}
                Err(mpsc::TryRecvError::Empty) => {}
                Err(mpsc::TryRecvError::Disconnected) => {
                    flow.down_eof = true;
                }
            }
        }
        if flow.down_eof && flow.tx_tail_off >= flow.tx_tail.len() && sock.may_send() {
            sock.close();
        }

        if !sock.is_open() {
            to_remove.push(*key);
        }
    }

    for k in to_remove {
        if let Some(flow) = flows.remove(&k) {
            sockets.remove(flow.handle);
        }
    }
}

fn spawn_upstream_tcp_worker(
    key: FlowKey,
    up_rx: mpsc::Receiver<Vec<u8>>,
    down_tx: mpsc::SyncSender<Vec<u8>>,
    down_closed: Arc<AtomicBool>,
    cfg_lock: Arc<RwLock<DpiConfig>>,
    wake: WakePipe,
) {
    thread::spawn(move || {
        let target = SocketAddr::new(IpAddr::V4(key.dst_ip), key.dst_port);
        let mut upstream = match connect_protected_tcp(target, Duration::from_secs(6)) {
            Ok(s) => s,
            Err(_) => {
                down_closed.store(true, Ordering::Relaxed);
                wake.wake();
                return;
            }
        };
        let _ = upstream.set_nodelay(true);
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(90)));

        let reader_stream = match upstream.try_clone() {
            Ok(s) => s,
            Err(_) => {
                down_closed.store(true, Ordering::Relaxed);
                wake.wake();
                return;
            }
        };

        let dc = Arc::clone(&down_closed);
        let wk = wake.clone();
        let reader_handle = thread::spawn(move || {
            let mut s = reader_stream;
            let mut rbuf = [0u8; 16384];
            loop {
                match s.read(&mut rbuf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let send_res = down_tx.send(rbuf[..n].to_vec());
                        wk.wake();
                        if send_res.is_err() {
                            break;
                        }
                    }
                    Err(ref e)
                        if e.kind() == io::ErrorKind::WouldBlock
                            || e.kind() == io::ErrorKind::TimedOut =>
                    {
                        continue;
                    }
                    Err(_) => break,
                }
            }
            dc.store(true, Ordering::Relaxed);
            wk.wake();
        });

        let mut first_packet = true;
        while let Ok(mut data) = up_rx.recv() {
            if first_packet {
                first_packet = false;
                let cfg = cfg_lock.read().map(|g| g.clone()).unwrap_or_default();
                if data.first() == Some(&0x16) {
                    if send_tls_with_dpi(&mut upstream, &data, &cfg).is_err() {
                        break;
                    }
                    continue;
                } else if cfg.http_host_case && tamper_http_host_case(&mut data) {
                    let frag = (cfg.http_frag_size as usize).clamp(1, 2);
                    if data.len() > frag + 4 {
                        let _ = upstream.write_all(&data[..frag]);
                        let _ = upstream.flush();
                        thread::sleep(Duration::from_millis(2));
                        if upstream.write_all(&data[frag..]).is_err() {
                            break;
                        }
                        continue;
                    }
                }
            }
            if upstream.write_all(&data).is_err() {
                break;
            }
        }

        let _ = upstream.shutdown(std::net::Shutdown::Write);
        let _ = reader_handle.join();
    });
}

fn connect_protected_tcp(addr: SocketAddr, timeout: Duration) -> io::Result<TcpStream> {
    let SocketAddr::V4(v4) = addr else {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "IPv4 only"));
    };
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    if !protect_raw_fd(fd) {
        unsafe {
            libc::close(fd);
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VpnService.protect failed",
        ));
    }

    let raw_flags = unsafe { libc::fcntl(fd, libc::F_GETFL, 0) };
    if raw_flags >= 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, raw_flags | libc::O_NONBLOCK);
        }
    }

    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: v4.port().to_be(),
        sin_addr: libc::in_addr {
            s_addr: u32::from_ne_bytes(v4.ip().octets()),
        },
        sin_zero: [0; 8],
    };

    let rc = unsafe {
        libc::connect(
            fd,
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EINPROGRESS) {
            unsafe {
                libc::close(fd);
            }
            return Err(err);
        }
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let pr = unsafe { libc::poll(&mut pfd, 1, timeout.as_millis() as i32) };
        if pr <= 0 {
            unsafe {
                libc::close(fd);
            }
            return Err(io::Error::new(io::ErrorKind::TimedOut, "connect timeout"));
        }
        let mut so_err: libc::c_int = 0;
        let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                &mut so_err as *mut _ as *mut libc::c_void,
                &mut len,
            );
        }
        if so_err != 0 {
            unsafe {
                libc::close(fd);
            }
            return Err(io::Error::from_raw_os_error(so_err));
        }
    }

    if raw_flags >= 0 {
        unsafe {
            libc::fcntl(fd, libc::F_SETFL, raw_flags & !libc::O_NONBLOCK);
        }
    }
    Ok(unsafe { TcpStream::from_raw_fd(fd) })
}

fn create_protected_udp_socket() -> io::Result<UdpSocket> {
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    if !protect_raw_fd(fd) {
        unsafe {
            libc::close(fd);
        }
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "VpnService.protect failed",
        ));
    }
    let sa = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: 0,
        sin_addr: libc::in_addr { s_addr: 0 },
        sin_zero: [0; 8],
    };
    let rc = unsafe {
        libc::bind(
            fd,
            &sa as *const libc::sockaddr_in as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        let e = io::Error::last_os_error();
        unsafe {
            libc::close(fd);
        }
        return Err(e);
    }
    Ok(unsafe { UdpSocket::from_raw_fd(fd) })
}

fn build_ipv4_udp_packet(
    src_ip: Ipv4Addr,
    src_port: u16,
    dst_ip: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let total_len = (20 + 8 + payload.len()) as u16;
    let mut pkt = vec![0u8; total_len as usize];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&total_len.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_UDP;
    pkt[12..16].copy_from_slice(&src_ip.octets());
    pkt[16..20].copy_from_slice(&dst_ip.octets());

    pkt[20..22].copy_from_slice(&src_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&dst_port.to_be_bytes());
    pkt[24..26].copy_from_slice(&udp_len.to_be_bytes());
    pkt[28..].copy_from_slice(payload);
    recalc_checksums(&mut pkt);
    pkt
}

fn build_ipv4_tcp_rst_ack(
    orig: &[u8],
    parsed: &ParsedPacket,
    client_ip: Ipv4Addr,
    srv_ip: Ipv4Addr,
) -> Vec<u8> {
    let ihl = parsed.ip_header_len;
    let orig_seq = u32::from_be_bytes([orig[ihl + 4], orig[ihl + 5], orig[ihl + 6], orig[ihl + 7]]);
    let ack_num = orig_seq.wrapping_add(1);
    let mut pkt = vec![0u8; 40];
    pkt[0] = 0x45;
    pkt[2..4].copy_from_slice(&40u16.to_be_bytes());
    pkt[6..8].copy_from_slice(&0x4000u16.to_be_bytes());
    pkt[8] = 64;
    pkt[9] = PROTO_TCP;
    pkt[12..16].copy_from_slice(&srv_ip.octets());
    pkt[16..20].copy_from_slice(&client_ip.octets());

    pkt[20..22].copy_from_slice(&parsed.dst_port.to_be_bytes());
    pkt[22..24].copy_from_slice(&parsed.src_port.to_be_bytes());
    pkt[24..28].copy_from_slice(&0u32.to_be_bytes());
    pkt[28..32].copy_from_slice(&ack_num.to_be_bytes());
    pkt[32] = 0x50;
    pkt[33] = TCP_RST | TCP_ACK;
    recalc_checksums(&mut pkt);
    pkt
}

fn write_tun(tun_fd: RawFd, pkt: &[u8]) {
    for _ in 0..4 {
        let rc = unsafe { libc::write(tun_fd, pkt.as_ptr() as *const libc::c_void, pkt.len()) };
        if rc >= 0 {
            return;
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(libc::EAGAIN) || err.raw_os_error() == Some(libc::EWOULDBLOCK)
        {
            thread::yield_now();
            continue;
        }
        return;
    }
}

fn set_nonblocking(fd: RawFd) {
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL, 0);
        if flags >= 0 {
            let _ = libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK);
        }
    }
}

fn smol_now() -> SmolInstant {
    static START: Mutex<Option<StdInstant>> = Mutex::new(None);
    let mut guard = START.lock().unwrap();
    let t0 = *guard.get_or_insert_with(StdInstant::now);
    SmolInstant::from_millis(t0.elapsed().as_millis() as i64)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tun_gateway_accepts_any_ip_syn_and_emits_syn_ack() {
        let mut device = VirtualTunDevice::new(1500);
        let mut iface = create_tun_interface(&mut device);
        let mut sockets = SocketSet::new(Vec::new());

        let dst_ip = Ipv4Addr::new(93, 184, 216, 34);
        let mut sock = tcp::Socket::new(
            SocketBuffer::new(vec![0u8; 4096]),
            SocketBuffer::new(vec![0u8; 4096]),
        );
        sock.listen(IpListenEndpoint {
            addr: Some(IpAddress::Ipv4(dst_ip)),
            port: 443,
        })
        .unwrap();
        let _handle = sockets.add(sock);

        let mut syn = vec![0u8; 40];
        syn[0] = 0x45;
        syn[2..4].copy_from_slice(&40u16.to_be_bytes());
        syn[8] = 64;
        syn[9] = PROTO_TCP;
        syn[12..16].copy_from_slice(&[10, 10, 10, 2]);
        syn[16..20].copy_from_slice(&dst_ip.octets());
        syn[20..22].copy_from_slice(&51234u16.to_be_bytes());
        syn[22..24].copy_from_slice(&443u16.to_be_bytes());
        syn[24..28].copy_from_slice(&1000u32.to_be_bytes());
        syn[32] = 0x50;
        syn[33] = TCP_SYN;
        syn[34..36].copy_from_slice(&64240u16.to_be_bytes());
        recalc_checksums(&mut syn);

        device.rx_queue.push_back(syn);
        iface.poll(smol_now(), &mut device, &mut sockets);
        let tx = device
            .tx_queue
            .pop_front()
            .expect("smoltcp must respond with SYN+ACK");
        let parsed = parse_ip_packet(&tx).unwrap();
        assert_eq!(parsed.tcp_flags & (TCP_SYN | TCP_ACK), TCP_SYN | TCP_ACK);
    }
}
