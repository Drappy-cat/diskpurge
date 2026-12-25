# DiskPurge v4.0: Pemindai Cache Lintas Disk & Diagnostik Storage Windows

Aplikasi Web Dashboard lokal berbasis Python standard library untuk memindai, mengelompokkan tingkat keamanan, dan membersihkan sampah, cache sistem Windows, file tersembunyi lintas partisi, paket driver duplikat lama, duplikat file (SHA-256), program startup, serta disk virtual WSL2/Docker (`ext4.vhdx` / `docker_data.vhdx`) secara aman.

Dilengkapi **elevasi Administrator otomatis (UAC)**, **5-Tier Safety Classifier**, **Windows Usage Telemetry Engine** (UserAssist, FeatureUsage, BAM, dan proses aktif), **Whitelist Pengecualian Path**, serta **pemindaian ulang otomatis setiap selesai penghapusan**.

---

## Kemampuan Utama (v4.0)

### 1. Pemindaian Lintas Semua Disk & Item Tersembunyi
- **Cakupan Multi-Drive (`C:`, `D:`, `E:`, ...)**: Memindai seluruh partisi lokal tetap, termasuk folder tersembunyi (`$WINDOWS.~BT`, `Config.Msi`, `ESD`, `FOUND.000`, `Thumbs.db`, `.cache`, `__pycache__`, `*.tmp`, `*.dmp`, serta `SteamLibrary` shader/downloading) dan Recycle Bin di setiap drive.
- **Target Cache Lengkap**: Mencakup file sementara Windows (`%TEMP%`, `Windows\Temp`, `DirectX/GPU Shader Cache`, `thumbcache_*.db`, Windows Update `SoftwareDistribution\Download`, Delivery Optimization, log CBS/DISM/USOShared, `LiveKernelReports`), browser multi-profil (Chrome, Edge, Brave, Firefox, Opera), aplikasi (Spotify, Discord, Telegram, WhatsApp, Canva, Figma, Zoom, TikTok LIVE Studio, Teams, Slack, Notion, Obsidian, CapCut, Adobe Media Cache), dan cache developer (`npm`, `pip`, `uv`, Gradle, VS Code, Antigravity, Go, Playwright, Rust Cargo, NuGet, Yarn, pnpm, JetBrains, Android SDK, WinGet, Scoop, Chocolatey, Bun, Composer, serta review manual HuggingFace/PyTorch/Triton/Whisper).
- **Pemindaian Ulang Otomatis Pasca-Penghapusan**: Setiap aksi penghapusan nyata (file terpilih, kategori, satu item, pengosongan Recycle Bin, DriverStore, DISM, maupun kompresi VHDX) otomatis menyegarkan status kapasitas drive dan memindai ulang daftar terkait.

### 2. Akses Administrator Ketat (UAC Elevation & Port Handoff)
- **`run.bat` & `main.py` Auto-UAC**: Meminta hak Administrator saat dijalankan secara interaktif agar penghapusan cache sistem, log pembaruan Windows, folder tersembunyi, `pnputil`, DISM, dan `vssadmin` berjalan penuh tanpa penolakan izin.
- **Elevasi Langsung dari Browser**: Tombol **Aktifkan Administrator** (`POST /api/system-tools/elevate`) membuka sesi ter-elevasi melalui UAC dan menyerahkan port server secara otomatis.

### 3. Proteksi Keamanan Multi-Tier, Whitelist & Filter Umur
- **5 Tingkat Keamanan**: `Sangat Aman`, `Aman (Cache)`, `Perlu Review Manual`, `Risiko Tinggi`, dan `Sistem / Jangan Hapus`. Direktori inti Windows (`System32`, `SysWOW64`, `WinSxS`, `Servicing`, `Installer`, `Assembly`, `Program Files`, `System Volume Information`, dan root partisi) diblokir mutlak.
- **Whitelist Pengecualian Path (`data/whitelist.json`)**: Tandai file atau folder agar dilewati pada pemindaian dan terlindung saat pembersihan massal.
- **Filter Umur File & Safe Delete Recycle Bin**: Dialog konfirmasi mendukung mode **Pindah ke Recycle Bin (`SHFileOperationW`)** vs **Hapus Permanen**, filter umur minimum (`> 7 hari`, `> 14 hari`, `> 30 hari`), dan simulasi **Dry Run**.

### 4. Diagnostik Storage, Duplikat, Software & Alat Sistem
- **Alokasi Disk Interaktif**: Analisis folder utama per drive beserta drill-down bertingkat dengan breadcrumb.
- **File Besar, Duplikat SHA-256 & Dependencies**: Deteksi installer/arsip besar lintas disk, pencarian file kembar 3-tahap (Ukuran -> Partial Hash -> SHA-256), serta detektor `node_modules` / `.venv`.
- **Software (Win32 + Store UWP) & Startup Bloat**: Klasifikasi pemakaian nyata dari telemetri Windows serta kontrol nonaktif aman via `StartupApproved` untuk item `HKCU`.
- **Alat Pemulihan Sistem Lanjutan**:
  - **DriverStore Duplicate Cleaner (`pnputil`)**: Mendeteksi paket driver OEM lama yang tidak terikat ke hardware aktif (`HKLM\SYSTEM\CurrentControlSet\Control\Class`) dan menghapus tanpa `/force`.
  - **WinSxS DISM Inspector & Cleanup**: Analisis komponen update (`DISM /AnalyzeComponentStore`) dan pembersihan `/StartComponentCleanup` (opsional `/RestoreHealth`).
  - **Volume Shadow Copy Inspector (`vssadmin`)**: Memantau kuota `System Volume Information` dan opsi aman menghapus hanya 1 snapshot terlama (`/oldest`).
  - **WSL2 & Docker VHDX Compact (`diskpart`)**: Mendeteksi `ext4.vhdx` / `docker_data.vhdx` yang membengkak lalu memadatkan blok kosong.
  - **Hibernation & `cleanmgr`**: Pengaturan `hiberfil.sys` dan peluncur Windows Disk Cleanup.
- **Export Laporan (CSV & JSON) & Riwayat Persisten**: Ekspor hasil pemindaian maupun log riwayat (`data/cleaning_history.json`) ke CSV/JSON.

---

## Cara Menjalankan

1. Jalankan [run.bat](run.bat) (otomatis meminta izin Administrator UAC; gunakan `--no-elevate` bila ingin berjalan sebagai user standar).
2. Atau jalankan lewat terminal:
   ```bash
   python app.py
   ```
   Opsi tambahan:
   - `python app.py --no-elevate` : menjalankan server tanpa memicu prompt UAC.
   - `python app.py --no-browser 5231` : menjalankan server di port tertentu tanpa membuka browser otomatis.

---

## Pengujian Otomatis

Jalankan seluruh unit test dan API test (100% Python stdlib `unittest`):

```bash
python -m unittest discover -s tests -v
```

---

## Struktur Proyek

```text
Scanning cache dan trash/
├── app.py              # HTTP server lokal, REST API router, & ScanJobManager multi-thread
├── main.py             # Entry point dengan deteksi elevasi Administrator
├── bench_scan.py       # Script benchmark pemindaian & telemetri
├── run.bat             # Launcher Windows dengan auto-UAC
├── core/
│   ├── __init__.py
│   ├── analyzer.py     # Telemetri Windows (UserAssist/FeatureUsage/BAM), 5-Tier Safety, Software & Startup
│   ├── cleaner.py      # Scanner paralel lintas disk, Recycle Bin, DriverStore, DISM, vssadmin, VHDX, StorageAnalyzer
│   ├── duplicates.py   # Detektor file duplikat 3-tahap SHA-256 lintas disk & item tersembunyi
│   ├── exclusions.py   # Manager whitelist pengecualian path persisten (data/whitelist.json)
│   └── history.py      # Logger riwayat pembersihan persisten (data/cleaning_history.json)
├── static/
│   ├── index.html      # Antarmuka desktop sidebar + responsive mobile drawer, modal, & tab diagnostik
│   ├── style.css       # Tema Gelap/Terang (WCAG AA), multi-drive strip, tabel bersih, sticky bar
│   └── app.js          # Logika frontend, auto-rescan pasca-penghapusan, whitelist, export CSV/JSON
├── tests/              # Suite pengujian unit & HTTP API (unittest)
└── README.md           # Dokumentasi proyek
```
