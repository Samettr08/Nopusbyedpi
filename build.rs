use std::env;
use std::path::{Path, PathBuf};

fn main() {
    println!("cargo:rerun-if-changed=assets/app.ico");
    println!("cargo:rerun-if-changed=nopusbyedpi.exe.manifest");
    println!("cargo:rerun-if-changed=vendor/WinDivert64.sys");
    println!("cargo:rerun-if-changed=vendor/windivert/dll/windivert.c");
    println!("cargo:rerun-if-changed=vendor/windivert/include/windivert.h");
    println!("cargo:rustc-check-cfg=cfg(has_embedded_windivert_sys)");

    if Path::new("vendor/WinDivert64.sys").exists() {
        println!("cargo:rustc-cfg=has_embedded_windivert_sys");
    }

    #[cfg(target_os = "windows")]
    {
        compile_embedded_windivert_dll();

        let is_release = env::var("PROFILE").as_deref() == Ok("release");
        let mut res = winres::WindowsResource::new();
        if Path::new("assets/app.ico").exists() {
            res.set_icon("assets/app.ico");
        }
        if is_release && Path::new("nopusbyedpi.exe.manifest").exists() {
            res.set_manifest_file("nopusbyedpi.exe.manifest");
        }
        res.set("ProductName", "Nopusbyedpi");
        res.set("ProductVersion", "1.1.0");
        res.set("FileVersion", "1.1.0");
        res.set("FileDescription", "Nopusbyedpi v1.1 - guestiyy & samettr08");
        res.set("CompanyName", "guestiyy & samettr08");
        res.set("LegalCopyright", "guestiyy & samettr08");
        if let Err(e) = res.compile() {
            println!("cargo:warning=winres compile warning: {e}");
        }
    }
}

#[cfg(target_os = "windows")]
fn compile_embedded_windivert_dll() {
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let dll_out = out_dir.join("WinDivert.dll");
    let pdb_out = out_dir.join("WinDivertDll.pdb");
    let implib_out = out_dir.join("WinDivert.lib");
    let obj_out = out_dir.join("windivert.obj");

    let arch = match env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default().as_str() {
        "x86" => "x86",
        _ => "x64",
    };

    let mut cmd = cc::Build::new().get_compiler().to_command();
    for arg in [
        "/Ivendor\\windivert\\include",
        "/nologo",
        "/W1",
        "/WX-",
        "/O1",
        "/Oi",
        "/GS-",
        "/fp:precise",
        "/Zc:wchar_t",
        "/Zc:forScope",
        "/Zc:inline",
        "/Gd",
        "/TC",
        "/c",
        "vendor\\windivert\\dll\\windivert.c",
    ] {
        cmd.arg(arg);
    }
    cmd.arg(format!("/Fo{}", obj_out.display()));
    let c_out = cmd.output().expect("cl.exe windivert.c başarısız");
    if !c_out.status.success() {
        panic!(
            "WinDivert.c derleme hatası:\n{}\n{}",
            String::from_utf8_lossy(&c_out.stdout),
            String::from_utf8_lossy(&c_out.stderr)
        );
    }

    let mut link_cmd = cc::Build::new().get_compiler().to_command();
    link_cmd.arg("/nologo");
    link_cmd.arg(obj_out.as_os_str());
    link_cmd.args([
        "/link",
        "/NOLOGO",
        "kernel32.lib",
        "advapi32.lib",
        "/NODEFAULTLIB",
        "/DEF:vendor\\windivert\\dll\\windivert.def",
        "/ENTRY:WinDivertDllEntry",
        "/DYNAMICBASE",
        "/NXCOMPAT",
        "/DLL",
        &format!("/MACHINE:{arch}"),
        &format!("/PDB:{}", pdb_out.display()),
        &format!("/OUT:{}", dll_out.display()),
        &format!("/IMPLIB:{}", implib_out.display()),
    ]);
    let l_out = link_cmd.output().expect("link.exe WinDivert.dll başarısız");
    if !l_out.status.success() {
        panic!(
            "WinDivert.dll bağlama hatası:\n{}\n{}",
            String::from_utf8_lossy(&l_out.stdout),
            String::from_utf8_lossy(&l_out.stderr)
        );
    }
}
