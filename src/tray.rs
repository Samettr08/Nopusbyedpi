use std::sync::Arc;

use serde::{Deserialize, Serialize};
use tao::event_loop::EventLoopProxy;
use tray_icon::menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{
    Icon, MouseButton, MouseButtonState, Rect, TrayIcon, TrayIconBuilder, TrayIconEvent,
};

use crate::branding::{decode_png_rgba, EMBEDDED_TRAY_ACTIVE_PNG, EMBEDDED_TRAY_PAUSED_PNG};
use crate::controller::TelemetrySnapshot;
use crate::presets::{DpiConfig, PresetId};

#[derive(Debug, Clone)]
pub enum UserEvent {
    TrayToggle(Option<Rect>),
    TrayToggleEngine,
    TrayPreset(PresetId),
    TrayQuit,
    WakeInstance,
    Ipc(String),
    Tick,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum UiMessage {
    Ready,
    Drag,
    Hide,
    Toggle,
    Preset { preset: PresetId },
    SetAutoStart { enabled: bool },
}

#[derive(Serialize)]
pub struct UiStatePayload<'a> {
    pub cfg: &'a DpiConfig,
    pub snap: &'a TelemetrySnapshot,
    pub error: Option<&'a str>,
}

pub struct TrayController {
    tray_icon: TrayIcon,
    icon_active: Icon,
    icon_paused: Icon,
    item_toggle_engine: MenuItem,
}

impl TrayController {
    pub fn init(proxy: EventLoopProxy<UserEvent>, initially_active: bool) -> Result<Self, String> {
        let icon_active = load_tray_icon(EMBEDDED_TRAY_ACTIVE_PNG)?;
        let icon_paused = load_tray_icon(EMBEDDED_TRAY_PAUSED_PNG)?;

        let item_show = MenuItem::with_id("show", "Mini Ekranı Aç / Gizle", true, None);
        let item_toggle_engine = MenuItem::with_id(
            "toggle_engine",
            if initially_active { "Durdur" } else { "Başlat" },
            true,
            None,
        );
        let item_p_auto = MenuItem::with_id("preset_auto", "Mod: Otomatik", true, None);
        let item_p_game = MenuItem::with_id("preset_game", "Mod: GameMod", true, None);
        let item_p_guard = MenuItem::with_id("preset_guard", "Mod: GuardPass", true, None);
        let item_quit = MenuItem::with_id("quit", "Çıkış", true, None);

        let menu = Menu::with_items(&[
            &item_show,
            &item_toggle_engine,
            &PredefinedMenuItem::separator(),
            &item_p_auto,
            &item_p_game,
            &item_p_guard,
            &PredefinedMenuItem::separator(),
            &item_quit,
        ])
        .map_err(|e| format!("Tepsi menüsü hatası: {e}"))?;

        let initial_icon = if initially_active {
            icon_active.clone()
        } else {
            icon_paused.clone()
        };

        // Tepsi adı "sidebar", ikon sadece N + Wi-Fi (metinsiz)
        let tray_icon = TrayIconBuilder::new()
            .with_tooltip("sidebar")
            .with_icon(initial_icon)
            .with_menu(Box::new(menu))
            .build()
            .map_err(|e| format!("Tepsi ikonu oluşturulamadı: {e}"))?;

        tray_icon.set_show_menu_on_left_click(false);

        let p1 = proxy.clone();
        TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                rect,
                ..
            } = event
            {
                let _ = p1.send_event(UserEvent::TrayToggle(Some(rect)));
            }
        }));

        let p2 = proxy;
        MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
            let ev = match event.id.0.as_str() {
                "show" => Some(UserEvent::TrayToggle(None)),
                "toggle_engine" => Some(UserEvent::TrayToggleEngine),
                "preset_auto" => Some(UserEvent::TrayPreset(PresetId::Otomatik)),
                "preset_game" => Some(UserEvent::TrayPreset(PresetId::GameMod)),
                "preset_guard" => Some(UserEvent::TrayPreset(PresetId::GuardPass)),
                "quit" => Some(UserEvent::TrayQuit),
                _ => None,
            };
            if let Some(e) = ev {
                let _ = p2.send_event(e);
            }
        })));

        Ok(Self {
            tray_icon,
            icon_active,
            icon_paused,
            item_toggle_engine,
        })
    }

    pub fn set_active_state(&self, active: bool) {
        let icon = if active {
            self.icon_active.clone()
        } else {
            self.icon_paused.clone()
        };
        let _ = self.tray_icon.set_icon(Some(icon));
        let _ = self.tray_icon.set_tooltip(Some("sidebar"));
        self.item_toggle_engine
            .set_text(if active { "Durdur" } else { "Başlat" });
    }
}

fn load_tray_icon(png_bytes: &[u8]) -> Result<Icon, String> {
    let (rgba, w, h) = decode_png_rgba(png_bytes).ok_or("Tepsi PNG çözümlenemedi")?;
    Icon::from_rgba(rgba, w, h).map_err(|e| format!("Tray Icon oluşturulamadı: {e}"))
}

pub fn apply_dwm_rounded_style(hwnd_val: isize, active: bool) {
    #[cfg(target_os = "windows")]
    if hwnd_val != 0 {
        #[link(name = "dwmapi")]
        extern "system" {
            fn DwmSetWindowAttribute(
                hwnd: isize,
                dw_attribute: u32,
                pv_attribute: *const std::ffi::c_void,
                cb_attribute: u32,
            ) -> i32;
        }
        const DWMWA_WINDOW_CORNER_PREFERENCE: u32 = 33;
        const DWMWA_BORDER_COLOR: u32 = 34;
        const DWMWCP_ROUND: u32 = 2;
        let corner = DWMWCP_ROUND;
        let border_colorref: u32 = if active { 0x00FFFFFF } else { 0x00444444 };
        unsafe {
            let _ = DwmSetWindowAttribute(
                hwnd_val,
                DWMWA_WINDOW_CORNER_PREFERENCE,
                &corner as *const u32 as *const std::ffi::c_void,
                std::mem::size_of::<u32>() as u32,
            );
            let _ = DwmSetWindowAttribute(
                hwnd_val,
                DWMWA_BORDER_COLOR,
                &border_colorref as *const u32 as *const std::ffi::c_void,
                std::mem::size_of::<u32>() as u32,
            );
        }
    }
    #[cfg(not(target_os = "windows"))]
    let _ = (hwnd_val, active);
}

#[allow(dead_code)]
pub fn pick_windivert_sys_file(hwnd_val: isize) -> Option<std::path::PathBuf> {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::UI::Controls::Dialogs::{
            GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_PATHMUSTEXIST, OPENFILENAMEW,
        };
        let mut buf = [0u16; 512];
        let filter: Vec<u16> = "WinDivert64.sys\0WinDivert*.sys\0All Files\0*.*\0\0"
            .encode_utf16()
            .collect();
        let title: Vec<u16> = "WinDivert64.sys Seçin\0".encode_utf16().collect();
        let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = hwnd_val as _;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = buf.as_mut_ptr();
        ofn.nMaxFile = buf.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST;

        let ok = unsafe { GetOpenFileNameW(&mut ofn) };
        if ok != 0 {
            let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
            let path_str = String::from_utf16_lossy(&buf[..end]);
            if !path_str.is_empty() {
                return Some(std::path::PathBuf::from(path_str));
            }
        }
        None
    }
    #[cfg(not(target_os = "windows"))]
    {
        let _ = hwnd_val;
        None
    }
}

pub fn compute_popup_position(
    window: &tao::window::Window,
    tray_rect: Option<Rect>,
    win_w_logical: f64,
    win_h_logical: f64,
) -> tao::dpi::PhysicalPosition<i32> {
    let scale = window.scale_factor().max(1.0);
    let win_w = (win_w_logical * scale) as i32;
    let win_h = (win_h_logical * scale) as i32;
    let (wa_l, wa_t, wa_r, wa_b) = get_work_area_px();

    let mut x = wa_r - win_w - (12.0 * scale) as i32;
    let mut y = wa_b - win_h - (12.0 * scale) as i32;

    if let Some(r) = tray_rect {
        let icon_cx = (r.position.x + (r.size.width as f64) * 0.5) as i32;
        x = (icon_cx - win_w / 2).clamp(wa_l + 8, wa_r - win_w - 8);
        let icon_top = r.position.y as i32;
        if icon_top > wa_t + win_h + 16 {
            y = (icon_top - win_h - 10).clamp(wa_t + 8, wa_b - win_h - 8);
        }
    }

    tao::dpi::PhysicalPosition::new(x, y)
}

fn get_work_area_px() -> (i32, i32, i32, i32) {
    #[cfg(target_os = "windows")]
    {
        use windows_sys::Win32::Foundation::RECT;
        use windows_sys::Win32::UI::WindowsAndMessaging::{SystemParametersInfoW, SPI_GETWORKAREA};
        let mut rect = RECT {
            left: 0,
            top: 0,
            right: 1920,
            bottom: 1040,
        };
        unsafe {
            SystemParametersInfoW(SPI_GETWORKAREA, 0, &mut rect as *mut RECT as *mut _, 0);
        }
        (rect.left, rect.top, rect.right, rect.bottom)
    }
    #[cfg(not(target_os = "windows"))]
    {
        (0, 0, 1920, 1040)
    }
}

pub fn wake_native_window(hwnd_val: isize) {
    #[cfg(target_os = "windows")]
    if hwnd_val != 0 {
        use windows_sys::Win32::Foundation::HWND;
        use windows_sys::Win32::UI::WindowsAndMessaging::{SetForegroundWindow, ShowWindow, SW_SHOW};
        unsafe {
            let hwnd = hwnd_val as HWND;
            ShowWindow(hwnd, SW_SHOW);
            SetForegroundWindow(hwnd);
        }
    }
}
