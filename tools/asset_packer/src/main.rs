use std::fs::{self, File};
use std::io::BufWriter;
use std::path::PathBuf;

use gif::{Encoder, Frame, Repeat};
use ico::{IconDir, IconDirEntry, IconImage, ResourceType};
use image::imageops::FilterType;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let assets_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../assets");
    let renders_dir = assets_dir.join("renders");
    let frames_dir = renders_dir.join("gif_frames");

    // 1. Collect rendered PNG frames and build animated GIF (360x360 crisp & lightweight for embedding)
    let mut frame_paths: Vec<_> = fs::read_dir(&frames_dir)?
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("png"))
        .collect();
    frame_paths.sort();

    if frame_paths.is_empty() {
        return Err("No rendered gif frames found!".into());
    }

    let gif_w: u16 = 384;
    let gif_h: u16 = 384;
    let gif_out = assets_dir.join("nopusbyedpi_logo.gif");
    let mut out_file = BufWriter::new(File::create(&gif_out)?);
    let mut encoder = Encoder::new(&mut out_file, gif_w, gif_h, &[])?;
    encoder.set_repeat(Repeat::Infinite)?;

    for path in &frame_paths {
        let img = image::open(path)?
            .resize_exact(gif_w as u32, gif_h as u32, FilterType::Lanczos3)
            .to_rgba8();
        let mut raw = img.into_raw();
        // Speed 5 = high-quality NeuQuant color palette per frame
        let mut frame = Frame::from_rgba_speed(gif_w, gif_h, &mut raw, 5);
        frame.delay = 4; // 40ms -> 25 fps
        encoder.write_frame(&frame)?;
    }
    drop(encoder);
    println!("Generated {}", gif_out.display());

    // Copy splash PNG
    let splash_src = renders_dir.join("nopusbyedpi_splash.png");
    if splash_src.exists() {
        fs::copy(&splash_src, assets_dir.join("nopusbyedpi_splash.png"))?;
    }

    // 2. Build multi-resolution .ico files for tray_active, tray_paused, and app.ico
    for (variant, out_name) in [
        ("active", "tray_active.ico"),
        ("paused", "tray_paused.ico"),
        ("active", "app.ico"),
    ] {
        let src_png = renders_dir.join(format!("icon_{variant}.png"));
        let base_img = image::open(&src_png)?;
        let mut icon_dir = IconDir::new(ResourceType::Icon);

        for size in [16u32, 24, 32, 48, 64, 128, 256] {
            let resized = base_img.resize_exact(size, size, FilterType::Lanczos3).to_rgba8();
            let icon_img = IconImage::from_rgba_data(size, size, resized.into_raw());
            icon_dir.add_entry(IconDirEntry::encode(&icon_img)?);
        }

        let ico_path = assets_dir.join(out_name);
        let mut f = BufWriter::new(File::create(&ico_path)?);
        icon_dir.write(&mut f)?;
        println!("Generated {}", ico_path.display());

        // Also save crisp 256px PNG copies for embedded egui/tray RGBA loading
        if out_name != "app.ico" {
            let png_copy = base_img.resize_exact(128, 128, FilterType::Lanczos3);
            png_copy.save(assets_dir.join(format!("tray_{variant}.png")))?;
        }
    }

    Ok(())
}
