//! Blender ile üretilmiş gömülü logo GIF animasyonu, tepsi ikonları ve WinDivert.dll.

#[allow(dead_code)]
pub const EMBEDDED_LOGO_GIF: &[u8] = include_bytes!("../assets/nopusbyedpi_logo.gif");
pub const EMBEDDED_TRAY_ACTIVE_PNG: &[u8] = include_bytes!("../assets/tray_active.png");
pub const EMBEDDED_TRAY_PAUSED_PNG: &[u8] = include_bytes!("../assets/tray_paused.png");

#[cfg(target_os = "windows")]
pub const EMBEDDED_WINDIVERT_DLL: &[u8] = include_bytes!(concat!(env!("OUT_DIR"), "/WinDivert.dll"));

#[cfg(has_embedded_windivert_sys)]
pub const EMBEDDED_WINDIVERT_SYS: Option<&[u8]> = Some(include_bytes!("../vendor/WinDivert64.sys"));

#[cfg(not(has_embedded_windivert_sys))]
pub const EMBEDDED_WINDIVERT_SYS: Option<&[u8]> = None;

pub fn decode_png_rgba(bytes: &[u8]) -> Option<(Vec<u8>, u32, u32)> {
    let img = image::load_from_memory_with_format(bytes, image::ImageFormat::Png).ok()?;
    let rgba = img.to_rgba8();
    let (w, h) = rgba.dimensions();
    Some((rgba.into_raw(), w, h))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn embedded_blender_assets_and_windivert_dll_are_valid() {
        assert!(EMBEDDED_LOGO_GIF.starts_with(b"GIF89a"));
        assert!(EMBEDDED_LOGO_GIF.len() > 100_000);

        let (act, aw, ah) = decode_png_rgba(EMBEDDED_TRAY_ACTIVE_PNG).unwrap();
        assert_eq!((aw, ah), (128, 128));
        assert_eq!(act.len(), 128 * 128 * 4);

        let (psd, pw, ph) = decode_png_rgba(EMBEDDED_TRAY_PAUSED_PNG).unwrap();
        assert_eq!((pw, ph), (128, 128));
        assert_eq!(psd.len(), 128 * 128 * 4);

        #[cfg(target_os = "windows")]
        assert_eq!(&EMBEDDED_WINDIVERT_DLL[..2], b"MZ");
    }
}
