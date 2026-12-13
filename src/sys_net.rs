//! Windows Sistem Ağ Koruyucusu: WinINet Proxy, WinHTTP Proxy ve Bağdaştırıcı DNS Yöneticisi.
//! Masaüstü uygulamaların (Roblox, Discord vb.) İSS'nin zehirli DNS'ine (195.175.254.2) düşmesini
//! engellemek için aktif ağ bağdaştırıcısını temiz DNS'e çeker ve durdurunca eski haline döndürür.

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::app_data_dir;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct AdapterDnsBackup {
    name: String,
    v4_was_dhcp: bool,
    v4_servers: Vec<String>,
    v6_was_dhcp: bool,
    v6_servers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct NetBackupState {
    wininet_enable: u32,
    wininet_server: Option<String>,
    wininet_override: Option<String>,
    winhttp_was_direct: bool,
    winhttp_server: Option<String>,
    #[serde(default)]
    env_vars: Vec<(String, Option<String>)>,
    adapters: Vec<AdapterDnsBackup>,
}

pub struct WindowsNetGuard {
    active: bool,
}

fn backup_file_path() -> PathBuf {
    app_data_dir().join("net_backup.json")
}

impl WindowsNetGuard {
    /// Eğer önceki oturum beklenmedik biçimde sonlandıysa yedeklenen ağ ayarlarını kurtarır.
    pub fn recover_if_needed() {
        let path = backup_file_path();
        if path.exists() {
            if let Ok(raw) = fs::read_to_string(&path) {
                if let Ok(st) = serde_json::from_str::<NetBackupState>(&raw) {
                    apply_restore(&st);
                }
            }
            let _ = fs::remove_file(&path);
        }
    }

    pub fn enable(
        proxy_addr: Option<&str>,
        apply_winhttp: bool,
        apply_system_dns: bool,
        local_dns_port53_ready: bool,
    ) -> Self {
        Self::recover_if_needed();

        #[cfg(target_os = "windows")]
        {
            let wininet_enable = read_reg_dword("ProxyEnable").unwrap_or(0);
            let wininet_server = read_reg_sz("ProxyServer");
            let wininet_override = read_reg_sz("ProxyOverride");
            let (winhttp_was_direct, winhttp_server) = read_winhttp_state();
            let env_keys = ["ALL_PROXY", "all_proxy", "http_proxy", "NO_PROXY"];
            let env_vars: Vec<(String, Option<String>)> = if proxy_addr.is_some() {
                env_keys
                    .iter()
                    .map(|&k| (k.to_string(), read_reg_sz_at(ENV_SUBKEY, k)))
                    .collect()
            } else {
                Vec::new()
            };
            let adapters = if apply_system_dns {
                list_connected_adapter_dns()
            } else {
                Vec::new()
            };

            let backup = NetBackupState {
                wininet_enable,
                wininet_server,
                wininet_override,
                winhttp_was_direct,
                winhttp_server,
                env_vars,
                adapters: adapters.clone(),
            };
            let _ = fs::create_dir_all(app_data_dir());
            if let Ok(json) = serde_json::to_string_pretty(&backup) {
                let _ = fs::write(backup_file_path(), json);
            }

            if let Some(addr) = proxy_addr {
                let _ = write_reg_dword("ProxyEnable", 1);
                let _ = write_reg_sz("ProxyServer", addr);
                let _ = write_reg_sz(
                    "ProxyOverride",
                    "localhost;*.localhost;127.*;10.*;172.16.*;192.168.*;<local>",
                );
                refresh_wininet();

                // Masaüstü uygulamaların (RobloxPlayerBeta.exe / libcurl) doğrudan çıkışta
                // engellenmesini önlemek ve yalnızca HTTPS/API isteklerini yönlendirmek için
                // SOCKS5h kullanıcı ortam değişkenini uygula (Oyun UDP paketlerini etkilemez).
                let socks_uri = format!("socks5h://{addr}");
                let http_uri = format!("http://{addr}");
                let _ = write_reg_sz_at(ENV_SUBKEY, "ALL_PROXY", &socks_uri);
                let _ = write_reg_sz_at(ENV_SUBKEY, "all_proxy", &socks_uri);
                let _ = write_reg_sz_at(ENV_SUBKEY, "http_proxy", &http_uri);
                let _ = write_reg_sz_at(ENV_SUBKEY, "NO_PROXY", "localhost,127.0.0.1,::1,192.168.*,10.*");
                broadcast_env_change();

                if apply_winhttp {
                    run_hidden(
                        "netsh",
                        &[
                            "winhttp",
                            "set",
                            "proxy",
                            &format!("proxy-server={addr}"),
                            "bypass-list=localhost;127.*;<local>",
                        ],
                    );
                }
            }

            if apply_system_dns && !adapters.is_empty() {
                let primary_v4 = if local_dns_port53_ready {
                    "127.0.0.1"
                } else {
                    "77.88.8.8"
                };
                let secondary_v4 = if local_dns_port53_ready {
                    "8.8.8.8"
                } else {
                    "8.8.8.8"
                };
                for ad in &adapters {
                    run_hidden(
                        "netsh",
                        &[
                            "interface",
                            "ip",
                            "set",
                            "dns",
                            &format!("name=\"{}\"", ad.name),
                            "static",
                            primary_v4,
                            "primary",
                        ],
                    );
                    run_hidden(
                        "netsh",
                        &[
                            "interface",
                            "ip",
                            "add",
                            "dns",
                            &format!("name=\"{}\"", ad.name),
                            secondary_v4,
                            "index=2",
                        ],
                    );
                    run_hidden(
                        "netsh",
                        &[
                            "interface",
                            "ipv6",
                            "set",
                            "dns",
                            &format!("name=\"{}\"", ad.name),
                            "static",
                            "2001:4860:4860::8888",
                            "primary",
                        ],
                    );
                }
                run_hidden("ipconfig", &["/flushdns"]);
            }
        }

        #[cfg(not(target_os = "windows"))]
        let _ = (proxy_addr, apply_winhttp, apply_system_dns, local_dns_port53_ready);

        Self { active: true }
    }

    pub fn restore(&mut self) {
        if !self.active {
            return;
        }
        self.active = false;
        let path = backup_file_path();
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(st) = serde_json::from_str::<NetBackupState>(&raw) {
                apply_restore(&st);
            }
        }
        let _ = fs::remove_file(&path);
    }
}

impl Drop for WindowsNetGuard {
    fn drop(&mut self) {
        self.restore();
    }
}

fn apply_restore(st: &NetBackupState) {
    #[cfg(target_os = "windows")]
    {
        let _ = write_reg_dword("ProxyEnable", st.wininet_enable);
        if let Some(ref srv) = st.wininet_server {
            let _ = write_reg_sz("ProxyServer", srv);
        } else {
            let _ = delete_reg_value("ProxyServer");
        }
        if let Some(ref ovr) = st.wininet_override {
            let _ = write_reg_sz("ProxyOverride", ovr);
        } else {
            let _ = delete_reg_value("ProxyOverride");
        }
        refresh_wininet();

        if st.winhttp_was_direct {
            run_hidden("netsh", &["winhttp", "reset", "proxy"]);
        } else if let Some(ref srv) = st.winhttp_server {
            run_hidden("netsh", &["winhttp", "set", "proxy", srv]);
        }

        if !st.env_vars.is_empty() {
            for (k, orig) in &st.env_vars {
                match orig {
                    Some(v) => {
                        let _ = write_reg_sz_at(ENV_SUBKEY, k, v);
                    }
                    None => {
                        let _ = delete_reg_value_at(ENV_SUBKEY, k);
                    }
                }
            }
            broadcast_env_change();
        }

        for ad in &st.adapters {
            if ad.v4_was_dhcp {
                run_hidden(
                    "netsh",
                    &[
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &format!("name=\"{}\"", ad.name),
                        "dhcp",
                    ],
                );
            } else if let Some((first, rest)) = ad.v4_servers.split_first() {
                run_hidden(
                    "netsh",
                    &[
                        "interface",
                        "ip",
                        "set",
                        "dns",
                        &format!("name=\"{}\"", ad.name),
                        "static",
                        first,
                        "primary",
                    ],
                );
                for (idx, s) in rest.iter().enumerate() {
                    run_hidden(
                        "netsh",
                        &[
                            "interface",
                            "ip",
                            "add",
                            "dns",
                            &format!("name=\"{}\"", ad.name),
                            s,
                            &format!("index={}", idx + 2),
                        ],
                    );
                }
            }

            if ad.v6_was_dhcp {
                run_hidden(
                    "netsh",
                    &[
                        "interface",
                        "ipv6",
                        "set",
                        "dns",
                        &format!("name=\"{}\"", ad.name),
                        "dhcp",
                    ],
                );
            } else if let Some((first, rest)) = ad.v6_servers.split_first() {
                run_hidden(
                    "netsh",
                    &[
                        "interface",
                        "ipv6",
                        "set",
                        "dns",
                        &format!("name=\"{}\"", ad.name),
                        "static",
                        first,
                        "primary",
                    ],
                );
                for (idx, s) in rest.iter().enumerate() {
                    run_hidden(
                        "netsh",
                        &[
                            "interface",
                            "ipv6",
                            "add",
                            "dns",
                            &format!("name=\"{}\"", ad.name),
                            s,
                            &format!("index={}", idx + 2),
                        ],
                    );
                }
            }
        }
        if !st.adapters.is_empty() {
            run_hidden("ipconfig", &["/flushdns"]);
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = st;
}

#[cfg(target_os = "windows")]
fn run_hidden(prog: &str, args: &[&str]) {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let _ = Command::new(prog)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output();
}

#[cfg(target_os = "windows")]
fn run_hidden_output(prog: &str, args: &[&str]) -> String {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    Command::new(prog)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).to_string())
        .unwrap_or_default()
}

#[cfg(target_os = "windows")]
fn read_winhttp_state() -> (bool, Option<String>) {
    let txt = run_hidden_output("netsh", &["winhttp", "show", "proxy"]);
    for line in txt.lines() {
        if let Some(rest) = line.split("Proxy Server(s)").nth(1) {
            if let Some(val) = rest.split(':').nth(1) {
                let s = val.trim().to_string();
                if !s.is_empty() {
                    return (false, Some(s));
                }
            }
        }
    }
    (true, None)
}

#[cfg(target_os = "windows")]
fn list_connected_adapter_dns() -> Vec<AdapterDnsBackup> {
    let ps_cmd = "Get-NetAdapter | Where-Object { $_.Status -eq 'Up' -and $_.Virtual -eq $false } | ForEach-Object { \
        $idx = $_.ifIndex; $name = $_.Name; \
        $v4 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue; \
        $v6 = Get-DnsClientServerAddress -InterfaceIndex $idx -AddressFamily IPv6 -ErrorAction SilentlyContinue; \
        $v4s = ($v4.ServerAddresses -join ','); $v6s = ($v6.ServerAddresses -join ','); \
        $v4dhcp = (Get-NetIPInterface -InterfaceIndex $idx -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp; \
        \"$name|$v4dhcp|$v4s|$v6s\" \
    }";
    let out = run_hidden_output("powershell", &["-NoProfile", "-Command", ps_cmd]);
    let mut res = Vec::new();
    for line in out.lines() {
        let parts: Vec<&str> = line.trim().split('|').collect();
        if parts.len() == 4 && !parts[0].is_empty() {
            let name = parts[0].to_string();
            let v4_dhcp = parts[1].eq_ignore_ascii_case("Enabled") || parts[1].is_empty();
            let v4_servers: Vec<String> = parts[2]
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            let v6_servers: Vec<String> = parts[3]
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| s.to_string())
                .collect();
            res.push(AdapterDnsBackup {
                name,
                v4_was_dhcp: v4_dhcp,
                v4_servers,
                v6_was_dhcp: true,
                v6_servers,
            });
        }
    }
    res
}

#[cfg(target_os = "windows")]
fn refresh_wininet() {
    use windows_sys::Win32::Networking::WinInet::{
        InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
    };
    unsafe {
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_SETTINGS_CHANGED,
            std::ptr::null_mut(),
            0,
        );
        InternetSetOptionW(
            std::ptr::null_mut(),
            INTERNET_OPTION_REFRESH,
            std::ptr::null_mut(),
            0,
        );
    }
}

#[cfg(target_os = "windows")]
const INET_SUBKEY: &str = "Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings";
#[cfg(target_os = "windows")]
const ENV_SUBKEY: &str = "Environment";

#[cfg(target_os = "windows")]
fn broadcast_env_change() {
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        SendMessageTimeoutW, HWND_BROADCAST, SMTO_ABORTIFHUNG, WM_SETTINGCHANGE,
    };
    let wide: Vec<u16> = "Environment\0".encode_utf16().collect();
    let mut res = 0usize;
    unsafe {
        let _ = SendMessageTimeoutW(
            HWND_BROADCAST,
            WM_SETTINGCHANGE,
            0,
            wide.as_ptr() as isize,
            SMTO_ABORTIFHUNG,
            250,
            &mut res,
        );
    }
}

#[cfg(target_os = "windows")]
fn read_reg_dword(name: &str) -> Option<u32> {
    let txt = run_hidden_output("reg", &["query", &format!("HKCU\\{INET_SUBKEY}"), "/v", name]);
    for tok in txt.split_whitespace() {
        if let Some(hex) = tok.strip_prefix("0x") {
            return u32::from_str_radix(hex, 16).ok();
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn read_reg_sz_at(subkey: &str, name: &str) -> Option<String> {
    let txt = run_hidden_output("reg", &["query", &format!("HKCU\\{subkey}"), "/v", name]);
    for line in txt.lines() {
        if line.contains(name) && line.contains("REG_SZ") {
            let parts: Vec<&str> = line.split("REG_SZ").collect();
            if parts.len() == 2 {
                return Some(parts[1].trim().to_string());
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
fn read_reg_sz(name: &str) -> Option<String> {
    read_reg_sz_at(INET_SUBKEY, name)
}

#[cfg(target_os = "windows")]
fn write_reg_dword(name: &str, val: u32) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let st = Command::new("reg")
        .args([
            "add",
            &format!("HKCU\\{INET_SUBKEY}"),
            "/v",
            name,
            "/t",
            "REG_DWORD",
            "/d",
            &val.to_string(),
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("reg add hatası: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err("ProxyEnable yazılamadı".into())
    }
}

#[cfg(target_os = "windows")]
fn write_reg_sz_at(subkey: &str, name: &str, val: &str) -> Result<(), String> {
    use std::os::windows::process::CommandExt;
    use std::process::Command;
    const CREATE_NO_WINDOW: u32 = 0x08000000;
    let st = Command::new("reg")
        .args([
            "add",
            &format!("HKCU\\{subkey}"),
            "/v",
            name,
            "/t",
            "REG_SZ",
            "/d",
            val,
            "/f",
        ])
        .creation_flags(CREATE_NO_WINDOW)
        .status()
        .map_err(|e| format!("reg add hatası: {e}"))?;
    if st.success() {
        Ok(())
    } else {
        Err(format!("{name} yazılamadı"))
    }
}

#[cfg(target_os = "windows")]
fn write_reg_sz(name: &str, val: &str) -> Result<(), String> {
    write_reg_sz_at(INET_SUBKEY, name, val)
}

#[cfg(target_os = "windows")]
fn delete_reg_value_at(subkey: &str, name: &str) -> Result<(), String> {
    run_hidden("reg", &["delete", &format!("HKCU\\{subkey}"), "/v", name, "/f"]);
    Ok(())
}

#[cfg(target_os = "windows")]
fn delete_reg_value(name: &str) -> Result<(), String> {
    delete_reg_value_at(INET_SUBKEY, name)
}

/// Bilgisayar açıldığında uygulamanın UAC takılmadan yüksek yetkiyle
/// otomatik açılıp bağlanması için Görev Zamanlayıcı kaydını günceller.
pub fn sync_windows_startup(enabled: bool) {
    #[cfg(target_os = "windows")]
    {
        const TASK_NAME: &str = "NopusbyedpiAutoStart";
        if enabled {
            if let Ok(exe) = std::env::current_exe() {
                let exe_str = exe.to_string_lossy();
                let tr = format!("\"{exe_str}\" --startup");
                run_hidden(
                    "schtasks",
                    &[
                        "/Create",
                        "/TN",
                        TASK_NAME,
                        "/TR",
                        &tr,
                        "/SC",
                        "ONLOGON",
                        "/RL",
                        "HIGHEST",
                        "/DELAY",
                        "0000:04",
                        "/F",
                    ],
                );
            }
        } else {
            run_hidden("schtasks", &["/Delete", "/TN", TASK_NAME, "/F"]);
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = enabled;
}
