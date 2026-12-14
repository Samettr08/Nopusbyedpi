use std::io::Write;
use std::net::TcpStream;
use std::thread;
use std::time::Duration;

use crate::packet::{parse_tls_client_hello_sni, split_tls_record_payload};
use crate::presets::{DpiConfig, TlsSplitMode};

pub const PREWARM_HOSTS: &[&str] = &[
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

#[cfg(target_os = "windows")]
pub fn send_oob_urgent_byte(stream: &TcpStream, byte: u8) {
    use std::os::windows::io::AsRawSocket;
    use windows_sys::Win32::Networking::WinSock::{send, MSG_OOB, SOCKET};
    let sock = stream.as_raw_socket() as SOCKET;
    let buf = [byte];
    unsafe {
        let _ = send(sock, buf.as_ptr(), 1, MSG_OOB as i32);
    }
}

#[cfg(unix)]
pub fn send_oob_urgent_byte(stream: &TcpStream, byte: u8) {
    use std::os::unix::io::AsRawFd;
    let fd = stream.as_raw_fd();
    let buf = [byte];
    unsafe {
        let _ = libc::send(fd, buf.as_ptr() as *const libc::c_void, 1, libc::MSG_OOB);
    }
}

#[cfg(not(any(target_os = "windows", unix)))]
pub fn send_oob_urgent_byte(_stream: &TcpStream, _byte: u8) {}

pub fn send_tls_with_dpi(
    upstream: &mut TcpStream,
    data: &[u8],
    cfg: &DpiConfig,
) -> std::io::Result<()> {
    if cfg.tls_split_mode == TlsSplitMode::None || data.len() < 16 {
        return upstream.write_all(data);
    }

    if cfg.tls_split_mode == TlsSplitMode::OneByteSplit {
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
