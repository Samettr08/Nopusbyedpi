use crate::doh::DohServer;
use crate::presets::{DnsMode, DpiConfig};
use serde::Serialize;
use crate::proxy_engine::ProxyEngine;
use crate::sys_net::WindowsNetGuard;
use crate::windivert_engine::{windivert_sys_available, WinDivertEngine};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ActiveMode {
    Stopped,
    KernelWinDivert,
    SmartProxyDoh,
}

#[derive(Debug, Clone, Serialize)]
pub struct TelemetrySnapshot {
    pub active: bool,
    pub status_label: &'static str,
    pub mode: ActiveMode,
    pub has_driver: bool,
}

pub struct EngineController {
    kernel: Option<WinDivertEngine>,
    proxy: Option<ProxyEngine>,
    doh: Option<DohServer>,
    net_guard: Option<WindowsNetGuard>,
    port53_doh: bool,
}

impl EngineController {
    pub fn new() -> Self {
        WindowsNetGuard::recover_if_needed();
        Self {
            kernel: None,
            proxy: None,
            doh: None,
            net_guard: None,
            port53_doh: false,
        }
    }

    pub fn is_running(&self) -> bool {
        self.kernel.is_some() || self.proxy.is_some()
    }

    pub fn active_proxy_addr(&self) -> Option<&'static str> {
        if self.proxy.is_some() {
            Some("127.0.0.1:8880")
        } else {
            None
        }
    }

    pub fn start(&mut self, cfg: &DpiConfig) -> Result<(), String> {
        self.stop();

        let doh_ep = if cfg.dns_mode != DnsMode::Disabled {
            Some(cfg.doh_endpoint.clone())
        } else {
            None
        };

        // Öncelik: WinDivert64.sys varsa sistem geneli Çekirdek (Kernel) Modu
        match WinDivertEngine::start(cfg.clone()) {
            Ok(wd) => {
                self.kernel = Some(wd);
                self.port53_doh = false;
                if cfg.manage_system_dns {
                    self.net_guard = Some(WindowsNetGuard::enable(None, false, true, false));
                }
                Ok(())
            }
            Err(_) => {
                // Sürücüsüz mod: Yerel DoH (port 53 dene, doluysa 5353) + Proxy + WindowsNetGuard
                let mut port53_ready = false;
                if let Some(ref ep) = doh_ep {
                    if let Ok(srv) = DohServer::start("127.0.0.1:53".into(), ep.clone()) {
                        self.doh = Some(srv);
                        port53_ready = true;
                    } else if let Ok(srv) = DohServer::start("127.0.0.1:5353".into(), ep.clone()) {
                        self.doh = Some(srv);
                    }
                }
                self.port53_doh = port53_ready;

                let px = ProxyEngine::start("127.0.0.1:8880".into(), cfg.clone(), doh_ep)?;
                self.proxy = Some(px);
                self.net_guard = Some(WindowsNetGuard::enable(
                    Some("127.0.0.1:8880"),
                    cfg.manage_winhttp_proxy,
                    cfg.manage_system_dns,
                    port53_ready,
                ));
                Ok(())
            }
        }
    }

    pub fn stop(&mut self) {
        if let Some(mut k) = self.kernel.take() {
            k.stop();
        }
        if let Some(mut p) = self.proxy.take() {
            p.stop();
        }
        if let Some(mut ng) = self.net_guard.take() {
            ng.restore();
        }
        if let Some(mut d) = self.doh.take() {
            d.stop();
        }
        self.port53_doh = false;
    }

    pub fn snapshot(&self) -> TelemetrySnapshot {
        let has_driver = windivert_sys_available().is_some();
        if self.kernel.is_some() {
            return TelemetrySnapshot {
                active: true,
                status_label: "Bağlı",
                mode: ActiveMode::KernelWinDivert,
                has_driver,
            };
        }

        if self.proxy.is_some() {
            return TelemetrySnapshot {
                active: true,
                status_label: "Bağlı",
                mode: ActiveMode::SmartProxyDoh,
                has_driver,
            };
        }

        TelemetrySnapshot {
            active: false,
            status_label: "Hazır",
            mode: ActiveMode::Stopped,
            has_driver,
        }
    }
}

impl Drop for EngineController {
    fn drop(&mut self) {
        self.stop();
    }
}
