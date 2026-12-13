<div align="center">

<img src="https://capsule-render.vercel.app/api?type=waving&color=000000&height=200&section=header&text=Nopusbyedpi&desc=Portable%20Windows%20DPI%20Bypass%20Engine%20%7C%20v1.1&fontSize=46&fontAlignY=38&descAlignY=60&fontColor=ffffff" width="100%" />

<p>
  <img src="assets/tray_active.png" alt="Nopusbyedpi Logo" width="108" />
</p>

<h3>Rust ile geliştirilmiş, tek paket taşınabilir Windows DPI atlatma aracı.</h3>

![Rust](https://img.shields.io/badge/Rust-000000?style=for-the-badge&logo=rust&logoColor=white)
![Windows 10 / 11](https://img.shields.io/badge/Windows_10_%2F_11-000000?style=for-the-badge&logo=windows&logoColor=white)
![Static CRT](https://img.shields.io/badge/Static_CRT-Zero_VCRUNTIME-000000?style=for-the-badge&logo=files&logoColor=white)
![Release](https://img.shields.io/badge/Release-v1.1.0-000000?style=for-the-badge&logo=github&logoColor=white)
![License](https://img.shields.io/badge/License-MIT_%2F_LGPL--3.0-000000?style=for-the-badge)

</div>

---

### // OVERVIEW

**Nopusbyedpi**, [cagritaskn/GoodbyeDPI-Turkey](https://github.com/cagritaskn/GoodbyeDPI-Turkey) yaklaşımından ilham alınarak sıfırdan **Rust** ile geliştirilmiş açık kaynaklı Windows DPI atlatma uygulamasıdır. Harici `vcruntime140.dll` / `VCRUNTIME140_1.dll` bağımlılığı olmadan başka Windows 10/11 bilgisayarlarda doğrudan çalışacak şekilde statik CRT (`+crt-static`) ile derlenir.

* **Tek Paket Taşınabilir `.exe`:** Tüm arayüz varlıkları (`ui.html`, ikonlar) ve `WinDivert.dll` tek çalıştırılabilir dosya içine gömülüdür; çalıştırıldığında `requireAdministrator` ile UAC izni ister.
* **3 Otomatik Koruma Modu:**
  * **`Otomatik`**: İlk 2 bayt TCP segment kesimi + SNI bölme (`TwoByteAndSni`) ve temiz DNS yarışıyla dengeli koruma.
  * **`GameMod`**: En düşük gecikmeli 1 bayt kesim (`OneByteSplit`); oyun UDP / QUIC paketlerine dokunmadan sıfır ping ve tam internet hızı.
  * **`GuardPass`**: Çoklu erken kesim, Winsock `MSG_OOB` acil bayt desenkronizasyonu ve üçlü SNI bölme (`OobAndEarlySplit`).
* **Masaüstü Uygulamalar & Oyun İstemcileri Desteği:**
  * `WinDivert64.sys` mevcut olduğunda sistem geneli **Çekirdek Modu** (`WinDivertEngine`) çalışır.
  * Sürücüsüz ortamda yerel **HTTP/HTTPS CONNECT + `SOCKS5h`** motoru (`127.0.0.1:8880`), paralel UDP + **DNS-over-HTTPS (DoH)** çözücü, alan adı ön-ısıtma (`prewarm`), BTK yönlendirme IP filtreleme (`195.175.254.2` / `2a01:358:4014:a00::3`) ve `WinINet` / `WinHTTP` / `HKCU\Environment` (`ALL_PROXY=socks5h://127.0.0.1:8880`) yönlendirmesini otomatik yönetir; kapatıldığında tüm ağ ayarlarını geri yükler.
* **Siyah-Beyaz Minimal Arayüz (`304×384`) & Sistem Tepsisi (`sidebar`):**
  * `tao` + `wry` (Edge WebView2) tabanlı sade arayüz; yalnızca bağlanma düğmesi ve mod seçimi.
  * Tepsi simgesinin üzerine gelindiğinde **`sidebar`** olarak görünür; sol tıkla mini ekranı açıp gizler.
* **PC Açılışında Otomatik Başlat ve Bağlan:**
  * Açık olduğunda Windows Görev Zamanlayıcı'ya `NopusbyedpiAutoStart` (`/SC ONLOGON /RL HIGHEST`) kaydını ekler, taşınabilir `.exe` konumunu güncel tutar ve `--startup` ile sistem açılışında UAC penceresi çıkarmadan arka planda bağlanır.

---

### // ARCHITECTURE & REPOSITORY STRUCTURE

```text
Nopusbyedpi/
├── .cargo/config.toml        # x86_64/i686 statik CRT (+crt-static) bağlama ayarları
├── build.rs                  # Gömülü WinDivert.dll derleme + v1.1 sürüm & manifest kaynağı
├── assets/                   # Uygulama (.ico) ve sistem tepsisi (128x128 PNG / .ico) ikonları
├── vendor/windivert/         # WinDivert C SDK ve upstream lisans dosyası (LGPL-3.0 / GPL-2.0+)
├── tools/                    # Blender 3D marka betiği ve çok çözünürlüklü varlık paketleyici
└── src/
    ├── main.rs               # Tekil örnek (SingleInstance), WebView2 IPC ve --startup yaşam döngüsü
    ├── controller.rs         # Çekirdek WinDivert <-> Sürücüsüz Proxy+DoH otomatik orkestrasyon
    ├── proxy_engine.rs       # HTTP/CONNECT + SOCKS5h motoru, OneByte/TwoByte/OOB-SNI teknikleri
    ├── doh.rs                # Yarışan UDP + RFC 8484 DoH çözücü, önbellek ve ön-ısıtma (prewarm)
    ├── sys_net.rs            # WinINet, WinHTTP, Adapter DNS, ALL_PROXY ve Task Scheduler yönetimi
    ├── windivert_engine.rs   # WinDivert çekirdek paket yakalama, sahte TTL ve sahte sağlama toplamı
    ├── packet.rs             # TLS ClientHello SNI ayrıştırma, TLS record ve TCP/IP paket yardımcıları
    ├── presets.rs            # Otomatik, GameMod ve GuardPass profilleri
    ├── config.rs             # %LOCALAPPDATA%\Nopusbyedpi\config.json kalıcı yapılandırma
    ├── tray.rs               # "sidebar" sistem tepsisi menüsü ve Windows 11 DWM köşe/çerçeve stili
    └── ui.html               # Siyah-beyaz animasyonlu mini-telefon arayüzü
```

---

### // BUILD FROM SOURCE

**Gereksinimler:** Windows 10/11 (x64), [Rust (MSVC toolchain)](https://rustup.rs/) ve C/C++ Build Tools (`cl.exe`).

```powershell
# Birim testlerini çalıştır
cargo test

# Canlı ISP doğrulama testleri (opsiyonel)
cargo test -- --ignored

# Harici VCRUNTIME bağımlılığı olmadan tek parça release derlemesi
cargo build --release
```

Derleme çıktısı `target\release\nopusbyedpi.exe` konumunda oluşturulur.

---

### // AUTHORS & CREDITS

<div align="center">

Developed by **[Samettr08](https://github.com/Samettr08)** & **guestiyy**  
Inspired by [cagritaskn/GoodbyeDPI-Turkey](https://github.com/cagritaskn/GoodbyeDPI-Turkey) & [WinDivert](https://reqrypt.org/windivert.html)

<img src="https://capsule-render.vercel.app/api?type=waving&color=000000&height=90&section=footer" width="100%" />

</div>
