use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TlsSplitMode {
    None,
    /// İlk 1 bayt hızlı bölme (GameMod: minimum gecikme)
    OneByteSplit,
    /// İlk 2 bayt + SNI içinden bölme (Otomatik varsayılan)
    TwoByteAndSni,
    /// Tek noktadan TLS ClientHello / SNI bölme
    SingleSni,
    /// GoodbyeDPI ters sıralı bölme (Reverse Frag)
    ReverseFrag,
    /// Çoklu parça + Ters Sıra (Disorder) + Window Clamp
    UltraDisorder,
    /// En güçlü çok katmanlı teknik: 2 bayt + MSG_OOB + SNI çoklu kesim
    OobAndEarlySplit,
    /// TLS Record katmanında bölme
    RecordSplit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsMode {
    Disabled,
    TurkeyYandex1253,
    BuiltInDoH,
    CustomUdp,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum PresetId {
    /// Tam otomatik uyumlu bypass
    #[serde(alias = "TurboTurkey", alias = "TurkeyClassic", alias = "Custom")]
    Otomatik,
    /// Sıfır ping ve tam hız için oyun modu (Discord + Roblox)
    GameMod,
    /// En zorlu ISS engelleri için çok katmanlı güçlü koruma
    #[serde(alias = "SuperonlineUltra")]
    GuardPass,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DpiConfig {
    pub preset: PresetId,
    pub http_host_case: bool,
    pub http_frag_size: u16,
    pub https_frag_size: u16,
    pub tls_split_mode: TlsSplitMode,
    pub frag_by_sni: bool,
    pub fake_ttl: u8,
    pub auto_ttl: bool,
    pub wrong_checksum: bool,
    pub wrong_seq: bool,
    pub fake_resend: u8,
    pub drop_passive_rst: bool,
    pub block_quic: bool,
    pub tcp_window_clamp: Option<u16>,
    pub oob_inject: bool,
    pub dns_mode: DnsMode,
    pub custom_dns_v4: String,
    pub custom_dns_port: u16,
    pub doh_endpoint: String,
    pub manage_system_dns: bool,
    pub manage_winhttp_proxy: bool,
    pub auto_start_bypass: bool,
    pub blacklist_domains: Vec<String>,
}

impl Default for DpiConfig {
    fn default() -> Self {
        Self::from_preset(PresetId::Otomatik)
    }
}

impl DpiConfig {
    pub fn from_preset(id: PresetId) -> Self {
        let base_dns_v4 = "77.88.8.8".to_string();
        let base_doh = "https://dns.google/dns-query".to_string();
        match id {
            PresetId::Otomatik => Self {
                preset: id,
                http_host_case: true,
                http_frag_size: 2,
                https_frag_size: 2,
                tls_split_mode: TlsSplitMode::TwoByteAndSni,
                frag_by_sni: true,
                fake_ttl: 5,
                auto_ttl: true,
                wrong_checksum: true,
                wrong_seq: true,
                fake_resend: 1,
                drop_passive_rst: true,
                block_quic: true,
                tcp_window_clamp: None,
                oob_inject: true,
                dns_mode: DnsMode::BuiltInDoH,
                custom_dns_v4: base_dns_v4,
                custom_dns_port: 1253,
                doh_endpoint: base_doh,
                manage_system_dns: true,
                manage_winhttp_proxy: true,
                auto_start_bypass: true,
                blacklist_domains: Vec::new(),
            },
            PresetId::GameMod => Self {
                preset: id,
                http_host_case: true,
                http_frag_size: 1,
                https_frag_size: 1,
                tls_split_mode: TlsSplitMode::OneByteSplit,
                frag_by_sni: true,
                fake_ttl: 5,
                auto_ttl: true,
                wrong_checksum: true,
                wrong_seq: true,
                fake_resend: 1,
                drop_passive_rst: true,
                block_quic: false, // Oyun UDP paketlerine asla dokunma (sıfır ping)
                tcp_window_clamp: None,
                oob_inject: false,
                dns_mode: DnsMode::BuiltInDoH,
                custom_dns_v4: base_dns_v4,
                custom_dns_port: 1253,
                doh_endpoint: base_doh,
                manage_system_dns: true,
                manage_winhttp_proxy: true,
                auto_start_bypass: true,
                blacklist_domains: Vec::new(),
            },
            PresetId::GuardPass => Self {
                preset: id,
                http_host_case: true,
                http_frag_size: 1,
                https_frag_size: 2,
                tls_split_mode: TlsSplitMode::OobAndEarlySplit,
                frag_by_sni: true,
                fake_ttl: 3,
                auto_ttl: true,
                wrong_checksum: true,
                wrong_seq: true,
                fake_resend: 2,
                drop_passive_rst: true,
                block_quic: true,
                tcp_window_clamp: Some(40),
                oob_inject: true,
                dns_mode: DnsMode::BuiltInDoH,
                custom_dns_v4: base_dns_v4,
                custom_dns_port: 1253,
                doh_endpoint: base_doh,
                manage_system_dns: true,
                manage_winhttp_proxy: true,
                auto_start_bypass: true,
                blacklist_domains: Vec::new(),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn three_modes_have_expected_values() {
        let auto = DpiConfig::from_preset(PresetId::Otomatik);
        assert_eq!(auto.tls_split_mode, TlsSplitMode::TwoByteAndSni);
        assert!(auto.manage_system_dns);
        assert!(auto.manage_winhttp_proxy);
        assert!(auto.oob_inject);

        let game = DpiConfig::from_preset(PresetId::GameMod);
        assert_eq!(game.tls_split_mode, TlsSplitMode::OneByteSplit);
        assert!(!game.block_quic);

        let guard = DpiConfig::from_preset(PresetId::GuardPass);
        assert_eq!(guard.tls_split_mode, TlsSplitMode::OobAndEarlySplit);
        assert_eq!(guard.fake_ttl, 3);
    }

    #[test]
    fn legacy_preset_names_migrate_gracefully() {
        let json = r#"{"preset":"TurboTurkey"}"#;
        let cfg: DpiConfig = serde_json::from_str(json).expect("legacy deserialization");
        assert_eq!(cfg.preset, PresetId::Otomatik);
    }
}
