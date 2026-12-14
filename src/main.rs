#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod branding;
mod config;
mod controller;
mod proxy_engine;
mod sys_net;
mod tray;
mod windivert_engine;

pub use nopus_core::{doh, packet, presets};

use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use branding::{decode_png_rgba, EMBEDDED_TRAY_ACTIVE_PNG, EMBEDDED_TRAY_PAUSED_PNG};
use config::{app_data_dir, load_config, save_config};
use controller::EngineController;
use presets::DpiConfig;
use single_instance::SingleInstance;
use sys_net::sync_windows_startup;
use tao::dpi::LogicalSize;
use tao::event::{Event, WindowEvent};
use tao::event_loop::{ControlFlow, EventLoopBuilder};
use tao::window::{Icon as TaoIcon, WindowBuilder};
use tray::{
    apply_dwm_rounded_style, compute_popup_position, wake_native_window, TrayController,
    UiMessage, UiStatePayload, UserEvent,
};
use wry::http::header::CONTENT_TYPE;
use wry::http::Response;
use wry::{WebContext, WebViewBuilder};

const PHONE_W: f64 = 304.0;
const PHONE_H: f64 = 384.0;
const INDEX_HTML: &str = include_str!("ui.html");

fn main() {
    let instance = SingleInstance::new("Nopusbyedpi_SingleInstance_Mutex_v1").ok();
    if let Some(ref inst) = instance {
        if !inst.is_single() {
            notify_existing_instance();
            return;
        }
    }

    let is_startup_launch = std::env::args().any(|a| a == "--startup");
    let event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
    let proxy = event_loop.create_proxy();

    let mut cfg = load_config();
    let auto_startup_flag = cfg.auto_start_bypass;
    thread::spawn(move || sync_windows_startup(auto_startup_flag));

    let mut controller = EngineController::new();
    let mut last_error: Option<String> = None;

    if cfg.auto_start_bypass {
        if let Err(e) = controller.start(&cfg) {
            last_error = Some(e);
        }
    }

    let mut win_builder = WindowBuilder::new()
        .with_title("Nopusbyedpi")
        .with_inner_size(LogicalSize::new(PHONE_W, PHONE_H))
        .with_decorations(false)
        .with_resizable(false)
        .with_always_on_top(true)
        .with_visible(!is_startup_launch)
        .with_background_color((5, 5, 5, 255));

    if let Some((rgba, w, h)) = decode_png_rgba(EMBEDDED_TRAY_ACTIVE_PNG) {
        if let Ok(icon) = TaoIcon::from_rgba(rgba, w, h) {
            win_builder = win_builder.with_window_icon(Some(icon));
        }
    }

    let window = win_builder.build(&event_loop).expect("Pencere oluşturulamadı");
    let hwnd_val = extract_hwnd(&window);
    let initially_active = controller.is_running();
    apply_dwm_rounded_style(hwnd_val, initially_active);

    // İlk açılışta ekranın ortası veya çalışma alanına temiz yerleştir
    let init_pos = compute_popup_position(&window, None, PHONE_W, PHONE_H);
    window.set_outer_position(init_pos);

    let mut tray_ctrl = TrayController::init(proxy.clone(), initially_active).ok();

    let web_data_dir = app_data_dir().join("webview2");
    let _ = std::fs::create_dir_all(&web_data_dir);
    let mut web_ctx = WebContext::new(Some(web_data_dir));

    let ipc_proxy = proxy.clone();
    let webview = WebViewBuilder::new_with_web_context(&mut web_ctx)
        .with_background_color((5, 5, 5, 255))
        .with_custom_protocol("nopus".into(), move |_id, request| {
            let path = request.uri().path();
            let (mime, body): (&str, Vec<u8>) = match path {
                "/" | "/index.html" => ("text/html; charset=utf-8", INDEX_HTML.as_bytes().to_vec()),
                "/tray_active.png" => ("image/png", EMBEDDED_TRAY_ACTIVE_PNG.to_vec()),
                "/tray_paused.png" => ("image/png", EMBEDDED_TRAY_PAUSED_PNG.to_vec()),
                _ => ("text/plain", b"Not found".to_vec()),
            };
            Response::builder()
                .header(CONTENT_TYPE, mime)
                .status(200)
                .body(body)
                .unwrap()
                .map(Into::into)
        })
        .with_url("http://nopus.localhost/index.html")
        .with_ipc_handler(move |req| {
            let _ = ipc_proxy.send_event(UserEvent::Ipc(req.body().to_string()));
        })
        .build(&window)
        .expect("WebView2 başlatılamadı");

    let hwnd_atomic = Arc::new(AtomicIsize::new(hwnd_val));
    spawn_wake_listener(Arc::clone(&hwnd_atomic), proxy.clone());

    let tick_running = Arc::new(AtomicBool::new(true));
    let tick_flag = Arc::clone(&tick_running);
    let tick_proxy = proxy.clone();
    thread::spawn(move || {
        while tick_flag.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(650));
            if tick_proxy.send_event(UserEvent::Tick).is_err() {
                break;
            }
        }
    });

    let mut is_visible = !is_startup_launch;
    let mut last_tray_state = Some(initially_active);

    let push_state = |wv: &wry::WebView, cfg: &DpiConfig, ctrl: &EngineController, err: &Option<String>| {
        let snap = ctrl.snapshot();
        let payload = UiStatePayload {
            cfg,
            snap: &snap,
            error: err.as_deref(),
        };
        if let Ok(json) = serde_json::to_string(&payload) {
            let _ = wv.evaluate_script(&format!("window.__updateState({json});"));
        }
    };

    let sync_tray_and_border =
        move |tray: &Option<TrayController>, last: &mut Option<bool>, active: bool| {
            if *last != Some(active) {
                if let Some(ref t) = tray {
                    t.set_active_state(active);
                }
                apply_dwm_rounded_style(hwnd_val, active);
                *last = Some(active);
            }
        };

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::WindowEvent {
                event: WindowEvent::CloseRequested,
                ..
            } => {
                is_visible = false;
                window.set_visible(false);
            }
            Event::UserEvent(ue) => match ue {
                UserEvent::Tick => {
                    if is_visible && controller.is_running() {
                        push_state(&webview, &cfg, &controller, &last_error);
                    }
                }
                UserEvent::WakeInstance => {
                    is_visible = true;
                    window.set_visible(true);
                    window.set_focus();
                    wake_native_window(hwnd_val);
                    push_state(&webview, &cfg, &controller, &last_error);
                }
                UserEvent::TrayToggle(rect) => {
                    if is_visible {
                        is_visible = false;
                        window.set_visible(false);
                    } else {
                        let pos = compute_popup_position(&window, rect, PHONE_W, PHONE_H);
                        window.set_outer_position(pos);
                        is_visible = true;
                        window.set_visible(true);
                        window.set_focus();
                        wake_native_window(hwnd_val);
                        push_state(&webview, &cfg, &controller, &last_error);
                    }
                }
                UserEvent::TrayToggleEngine => {
                    if controller.is_running() {
                        controller.stop();
                        last_error = None;
                    } else if let Err(e) = controller.start(&cfg) {
                        last_error = Some(e);
                    } else {
                        last_error = None;
                    }
                    sync_tray_and_border(&tray_ctrl, &mut last_tray_state, controller.is_running());
                    push_state(&webview, &cfg, &controller, &last_error);
                }
                UserEvent::TrayPreset(p) => {
                    let keep_auto = cfg.auto_start_bypass;
                    cfg = DpiConfig::from_preset(p);
                    cfg.auto_start_bypass = keep_auto;
                    save_config(&cfg);
                    if controller.is_running() {
                        if let Err(e) = controller.start(&cfg) {
                            last_error = Some(e);
                        } else {
                            last_error = None;
                        }
                    }
                    sync_tray_and_border(&tray_ctrl, &mut last_tray_state, controller.is_running());
                    push_state(&webview, &cfg, &controller, &last_error);
                }
                UserEvent::TrayQuit => {
                    tick_running.store(false, Ordering::Relaxed);
                    controller.stop();
                    tray_ctrl = None;
                    *control_flow = ControlFlow::Exit;
                }
                UserEvent::Ipc(raw) => {
                    if let Ok(msg) = serde_json::from_str::<UiMessage>(&raw) {
                        match msg {
                            UiMessage::Ready => {
                                push_state(&webview, &cfg, &controller, &last_error);
                            }
                            UiMessage::Drag => {
                                let _ = window.drag_window();
                            }
                            UiMessage::Hide => {
                                is_visible = false;
                                window.set_visible(false);
                            }
                            UiMessage::Toggle => {
                                if controller.is_running() {
                                    controller.stop();
                                    last_error = None;
                                } else if let Err(e) = controller.start(&cfg) {
                                    last_error = Some(e);
                                } else {
                                    last_error = None;
                                }
                                sync_tray_and_border(
                                    &tray_ctrl,
                                    &mut last_tray_state,
                                    controller.is_running(),
                                );
                                push_state(&webview, &cfg, &controller, &last_error);
                            }
                            UiMessage::Preset { preset } => {
                                let keep_auto = cfg.auto_start_bypass;
                                cfg = DpiConfig::from_preset(preset);
                                cfg.auto_start_bypass = keep_auto;
                                save_config(&cfg);
                                if controller.is_running() {
                                    if let Err(e) = controller.start(&cfg) {
                                        last_error = Some(e);
                                    } else {
                                        last_error = None;
                                    }
                                }
                                sync_tray_and_border(
                                    &tray_ctrl,
                                    &mut last_tray_state,
                                    controller.is_running(),
                                );
                                push_state(&webview, &cfg, &controller, &last_error);
                            }
                            UiMessage::SetAutoStart { enabled } => {
                                cfg.auto_start_bypass = enabled;
                                save_config(&cfg);
                                thread::spawn(move || sync_windows_startup(enabled));
                                if enabled && !controller.is_running() {
                                    if let Err(e) = controller.start(&cfg) {
                                        last_error = Some(e);
                                    } else {
                                        last_error = None;
                                    }
                                    sync_tray_and_border(
                                        &tray_ctrl,
                                        &mut last_tray_state,
                                        controller.is_running(),
                                    );
                                }
                                push_state(&webview, &cfg, &controller, &last_error);
                            }
                        }
                    }
                }
            },
            _ => {}
        }
    });
}

fn extract_hwnd(window: &tao::window::Window) -> isize {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    if let Ok(wh) = window.window_handle() {
        if let RawWindowHandle::Win32(h) = wh.as_raw() {
            return h.hwnd.get();
        }
    }
    0
}

fn spawn_wake_listener(hwnd_atomic: Arc<AtomicIsize>, proxy: tao::event_loop::EventLoopProxy<UserEvent>) {
    #[cfg(target_os = "windows")]
    thread::spawn(move || {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{CreateEventW, WaitForSingleObject, INFINITE};

        let name: Vec<u16> = "Local\\NopusbyedpiWakeEvent\0".encode_utf16().collect();
        let ev = unsafe { CreateEventW(std::ptr::null(), 0, 0, name.as_ptr()) };
        if ev.is_null() {
            return;
        }
        loop {
            let res = unsafe { WaitForSingleObject(ev, INFINITE) };
            if res != 0 {
                break;
            }
            wake_native_window(hwnd_atomic.load(Ordering::Acquire));
            let _ = proxy.send_event(UserEvent::WakeInstance);
        }
        unsafe {
            CloseHandle(ev);
        }
    });
    #[cfg(not(target_os = "windows"))]
    let _ = (hwnd_atomic, proxy);
}

fn notify_existing_instance() {
    #[cfg(target_os = "windows")]
    unsafe {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{OpenEventW, SetEvent, EVENT_MODIFY_STATE};

        let name: Vec<u16> = "Local\\NopusbyedpiWakeEvent\0".encode_utf16().collect();
        let ev = OpenEventW(EVENT_MODIFY_STATE, 0, name.as_ptr());
        if !ev.is_null() {
            SetEvent(ev);
            CloseHandle(ev);
        }
    }
}
