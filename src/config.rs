use std::fs;
use std::path::PathBuf;

use crate::presets::DpiConfig;

pub fn app_data_dir() -> PathBuf {
    if let Ok(local) = std::env::var("LOCALAPPDATA") {
        PathBuf::from(local).join("Nopusbyedpi")
    } else if let Ok(exe) = std::env::current_exe() {
        exe.parent()
            .map(|p| p.join("nopus_data"))
            .unwrap_or_else(|| PathBuf::from("."))
    } else {
        PathBuf::from(".")
    }
}

pub fn config_path() -> PathBuf {
    app_data_dir().join("config.json")
}

pub fn load_config() -> DpiConfig {
    let path = config_path();
    if let Ok(raw) = fs::read_to_string(&path) {
        if let Ok(saved) = serde_json::from_str::<DpiConfig>(&raw) {
            let mut merged = DpiConfig::from_preset(saved.preset);
            merged.auto_start_bypass = saved.auto_start_bypass;
            merged.blacklist_domains = saved.blacklist_domains;
            return merged;
        }
    }
    DpiConfig::default()
}

pub fn save_config(cfg: &DpiConfig) {
    let dir = app_data_dir();
    let _ = fs::create_dir_all(&dir);
    if let Ok(json) = serde_json::to_string_pretty(cfg) {
        let _ = fs::write(config_path(), json);
    }
}
