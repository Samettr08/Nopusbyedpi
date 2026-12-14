mod tun_device;
mod tun_router;

use std::os::unix::io::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};

use jni::objects::{GlobalRef, JByteArray, JClass, JObject, JString, JValue};
use jni::sys::{jboolean, jint, JNI_FALSE, JNI_TRUE};
use jni::{JNIEnv, JavaVM};
use nopus_core::doh::{CleanDnsResolver, DohTransportFn};
use nopus_core::presets::{DpiConfig, PresetId};
use nopus_core::tls_split::PREWARM_HOSTS;

struct VpnRuntime {
    running: Arc<AtomicBool>,
    wake_rd_fd: RawFd,
    wake_wr_fd: RawFd,
    tun_fd: RawFd,
    handle: Option<JoinHandle<()>>,
}

struct JniContext {
    jvm: JavaVM,
    service: GlobalRef,
}

static STATE: Mutex<Option<VpnRuntime>> = Mutex::new(None);
static CFG_LOCK: Mutex<Option<Arc<RwLock<DpiConfig>>>> = Mutex::new(None);
static JNI_CTX: Mutex<Option<JniContext>> = Mutex::new(None);

fn get_cfg_lock() -> Arc<RwLock<DpiConfig>> {
    let mut guard = CFG_LOCK.lock().unwrap();
    guard
        .get_or_insert_with(|| Arc::new(RwLock::new(DpiConfig::default())))
        .clone()
}

pub fn protect_raw_fd(fd: RawFd) -> bool {
    let (vm, service_ref) = {
        let guard = JNI_CTX.lock().unwrap();
        let Some(ref ctx) = *guard else {
            return true;
        };
        let vm_ptr = ctx.jvm.get_java_vm_pointer();
        let Ok(vm) = (unsafe { JavaVM::from_raw(vm_ptr) }) else {
            return false;
        };
        (vm, ctx.service.clone())
    };
    let Ok(mut env) = vm.attach_current_thread() else {
        return false;
    };
    match env.call_method(service_ref.as_obj(), "protect", "(I)Z", &[JValue::Int(fd)]) {
        Ok(val) => val.z().unwrap_or(false),
        Err(_) => {
            let _ = env.exception_clear();
            false
        }
    }
}

fn build_android_doh_transport() -> DohTransportFn {
    Arc::new(move |url: &str, query: &[u8]| -> Result<Vec<u8>, String> {
        let (jvm, service_ref) = {
            let guard = JNI_CTX.lock().unwrap();
            let Some(ref ctx) = *guard else {
                return Err("JNI bağlamı hazır değil".into());
            };
            let vm_ptr = ctx.jvm.get_java_vm_pointer();
            let vm = unsafe { JavaVM::from_raw(vm_ptr) }.map_err(|e| e.to_string())?;
            (vm, ctx.service.clone())
        };

        let mut env = jvm.attach_current_thread().map_err(|e| e.to_string())?;
        let j_url = env.new_string(url).map_err(|e| e.to_string())?;
        let j_query = env.byte_array_from_slice(query).map_err(|e| e.to_string())?;

        let call_res = env.call_method(
            service_ref.as_obj(),
            "dohPostNative",
            "(Ljava/lang/String;[B)[B",
            &[JValue::Object(&j_url), JValue::Object(&j_query)],
        );
        match call_res {
            Ok(val) => {
                let obj = val.l().map_err(|e| e.to_string())?;
                if obj.is_null() {
                    return Err("DoH null yanıt".into());
                }
                let jarr = JByteArray::from(obj);
                let out = env.convert_byte_array(&jarr).map_err(|e| e.to_string())?;
                if out.len() < 12 {
                    return Err("Kısa DoH yanıtı".into());
                }
                Ok(out)
            }
            Err(_) => {
                let _ = env.exception_clear();
                Err("Android DoH çağrısı başarısız".into())
            }
        }
    })
}

fn parse_preset_name(name: &str) -> PresetId {
    match name {
        "GameMod" => PresetId::GameMod,
        "GuardPass" => PresetId::GuardPass,
        _ => PresetId::Otomatik,
    }
}

fn stop_existing_vpn() {
    let mut rt_opt = STATE.lock().unwrap().take();
    if let Some(ref mut rt) = rt_opt {
        rt.running.store(false, Ordering::Relaxed);
        if rt.wake_wr_fd >= 0 {
            let b = [1u8];
            unsafe {
                let _ = libc::write(rt.wake_wr_fd, b.as_ptr() as *const libc::c_void, 1);
            }
        }
        if let Some(h) = rt.handle.take() {
            let _ = h.join();
        }
        unsafe {
            if rt.wake_rd_fd >= 0 {
                let _ = libc::close(rt.wake_rd_fd);
            }
            if rt.wake_wr_fd >= 0 {
                let _ = libc::close(rt.wake_wr_fd);
            }
            if rt.tun_fd >= 0 {
                let _ = libc::close(rt.tun_fd);
            }
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_nopusbyedpi_app_NopusNative_startVpn(
    mut env: JNIEnv,
    _cls: JClass,
    service: JObject,
    tun_fd: jint,
    preset_name: JString,
) -> jboolean {
    stop_existing_vpn();

    let mut pipe_fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(pipe_fds.as_mut_ptr()) } != 0 {
        return JNI_FALSE;
    }
    let pipe_rd = pipe_fds[0];
    let pipe_wr = pipe_fds[1];

    let preset_str: String = env
        .get_string(&preset_name)
        .map(|s| s.into())
        .unwrap_or_else(|_| "Otomatik".into());
    let cfg = DpiConfig::from_preset(parse_preset_name(&preset_str));
    let cfg_lock = get_cfg_lock();
    if let Ok(mut g) = cfg_lock.write() {
        *g = cfg.clone();
    }

    if let (Ok(vm), Ok(global_svc)) = (env.get_java_vm(), env.new_global_ref(service)) {
        let mut ctx_guard = JNI_CTX.lock().unwrap();
        *ctx_guard = Some(JniContext {
            jvm: vm,
            service: global_svc,
        });
    }

    let resolver = CleanDnsResolver::with_transport(
        cfg.doh_endpoint.clone(),
        format!("{}:{}", cfg.custom_dns_v4, cfg.custom_dns_port),
        Some(build_android_doh_transport()),
    );
    resolver.prewarm(PREWARM_HOSTS);

    let running = Arc::new(AtomicBool::new(true));
    let r_flag = Arc::clone(&running);

    let handle = thread::Builder::new()
        .name("nopus-android-tun".into())
        .spawn(move || {
            tun_router::run_tun_loop(tun_fd, pipe_rd, pipe_wr, r_flag, cfg_lock, resolver);
        });

    match handle {
        Ok(h) => {
            *STATE.lock().unwrap() = Some(VpnRuntime {
                running,
                wake_rd_fd: pipe_rd,
                wake_wr_fd: pipe_wr,
                tun_fd,
                handle: Some(h),
            });
            JNI_TRUE
        }
        Err(_) => {
            unsafe {
                let _ = libc::close(pipe_rd);
                let _ = libc::close(pipe_wr);
            }
            JNI_FALSE
        }
    }
}

#[no_mangle]
pub extern "system" fn Java_com_nopusbyedpi_app_NopusNative_stopVpn(_env: JNIEnv, _cls: JClass) {
    stop_existing_vpn();
    *JNI_CTX.lock().unwrap() = None;
}

#[no_mangle]
pub extern "system" fn Java_com_nopusbyedpi_app_NopusNative_updatePreset(
    mut env: JNIEnv,
    _cls: JClass,
    preset_name: JString,
) {
    let preset_str: String = env
        .get_string(&preset_name)
        .map(|s| s.into())
        .unwrap_or_else(|_| "Otomatik".into());
    let cfg = DpiConfig::from_preset(parse_preset_name(&preset_str));
    let cfg_lock = get_cfg_lock();
    if let Ok(mut g) = cfg_lock.write() {
        *g = cfg;
    };
}

#[no_mangle]
pub extern "system" fn Java_com_nopusbyedpi_app_NopusNative_isRunning(
    _env: JNIEnv,
    _cls: JClass,
) -> jboolean {
    let guard = STATE.lock().unwrap();
    if guard
        .as_ref()
        .is_some_and(|r| r.running.load(Ordering::Relaxed))
    {
        JNI_TRUE
    } else {
        JNI_FALSE
    }
}
