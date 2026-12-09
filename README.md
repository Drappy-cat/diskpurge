# 🚀 DiskPurge C: Advanced v3.6 — Smart Safety, Telemetry & Multi-Drive Storage Optimizer

Aplikasi cerdas, mendalam, dan aman berbasis Web Dashboard lokal untuk memindai, memilah, dan membersihkan sampah, cache, file duplikat, bloat startup, software jarang dipakai, dan file-file raksasa di **Windows Multi-Drive (`C:`, `D:`, `E:`)**.

Dilengkapi **5-Tier Safety Classifier**, **Windows Usage Telemetry Engine** (termasuk **BAM**), **Recycle Bin Safe Delete (`SHFileOperationW`)**, **Smart Duplicate Finder**, **Startup Analyzer**, **Drill-Down Multi-Drive Inspector**, dan **Cleaning History Log**.

---

## ✨ Fitur Lengkap (v3.0 – v3.6)

### 1. 🛡️ Pemilahan Keamanan Multi-Tier (5-Tier Safety Classifier) & Anti-Crash
Setiap kategori sampah, file besar, folder sistem, startup task, maupun software terpasang otomatis diklasifikasikan dan dijelaskan dampaknya:
- 🟢 **Sangat Aman (Nol Risiko)**: Sampah temporer murni (`%TEMP%`, `Windows\Temp`, `DirectX/GPU Shader Cache`, `thumbcache_*.db`, `Crash Dumps`, `Windows Update Download`, `Logs CBS/DISM`).
- 🔵 **Aman (Cache / Dormant)**: Cache multi-profil browser (`Chrome`, `Edge`, `Brave`), `NVIDIA App/Installer/OTA Artifacts`, developer cache (`npm`, `pip`, `.gradle`, `VS Code`, `Antigravity`, `Go`, `Playwright`, `Rust Cargo`, `JetBrains`, `Android`), serta software non-sistem yang tidak pernah dipakai.
- 🟡 **Perlu Review**: Recycle Bin, proyek yang baru saja diedit, arsip ZIP, video lama, dan software produktivitas yang sesekali dipakai.
- 🟠 **Risiko Tinggi**: Dokumen pribadi (`.pdf`, `.docx`, `.xlsx`, `.psd`, source code, database), file baru dipakai, dan software yang sering Anda gunakan sehari-hari.
- 🔴 **Sistem / Jangan Hapus**: Folder inti (`System32`, `WinSxS`, `Installer`, `Assembly`, `Program Files`), root drive apa pun (`C:\`, `D:\`), layanan keamanan/driver startup, serta runtime/UWP vital (Visual C++ Redistributable, .NET Runtime, Windows Store, Winget, Driver GPU/Audio). Dilindungi secara absolut agar Windows tidak crash.

### 2. ♻️ Safe Delete via Recycle Bin (`SHFileOperationW`) + Simulasi Dry Run *(v3.2)*
- Modal konfirmasi mendukung pemilihan **♻️ Pindah ke Recycle Bin (Bisa Di-restore)** vs **⚡ Hapus Permanen (Bebaskan Disk Seketika)**.
- Secara otomatis merekomendasikan mode **Recycle Bin** jika pilihan Anda mengandung item `Perlu Review` / `Risiko Tinggi`.

### 3. 🪞 Detektor File Duplikat Presisi Tinggi *(v3.3)*
- Algoritma **SHA-256 3-Tahap** (*Size Grouping → 64 KB Head+Tail Partial Hash → Full Streaming SHA-256*) di folder pengguna (`Downloads`, `Documents`, `Desktop`, `Pictures`, `Videos`).
- Secara otomatis memberi peringkat berkas asli (*"Pertahankan Asli"*) vs salinan ganda (`(1)`, `copy`) dan tombol 1-klik **Pilih Salinan Duplikat**.

### 4. 🌳 Interactive Drill-Down Multi-Drive Storage Analyzer *(v3.4 + v3.6)*
- Mendukung monitoring dan analisis folder untuk semua drive lokal (`C:`, `D:`, `E:`, dll.) melalui selector drive.
- Klik folder atau grafik batang mana saja untuk menelusuri isi sub-folder terdalam dengan **breadcrumbs navigasi**, tombol naik tingkat, label keamanan (termasuk deteksi `.vhdx` Docker/WSL2), dan ringkasan sub-folder boros langsung di akordion kategori.

### 5. 📊 Microsoft Store (UWP), BAM Telemetry & 🚀 Startup Bloat Analyzer *(v3.5)*
- **Windows Usage Telemetry**: Menggabungkan **Tasklist proses aktif**, **UserAssist**, **FeatureUsage AppSwitched / AppLaunch**, **Background Activity Moderator (BAM)**, dan **umur file**.
- **Win32 + Microsoft Store (UWP)**: Memindai aplikasi Registry maupun paket Appx/Store (`AppxManifest.xml`) serta memisahkan filter sumber `Win32` vs `Store UWP`.
- **Startup & Bloat Analyzer**: Membaca `HKCU`/`HKLM` `Run`, `RunOnce`, `Run32`, folder Startup, dan flag `StartupApproved` dengan tombol toggle aman non-destruktif untuk entri `HKCU` (sama persis dengan Task Manager Windows).

### 6. 📜 Riwayat Pembersihan Persisten & Progress Scan Real-Time *(v3.6)*
- **Real-Time Progress Tracking**: Pemindaian berjalan di thread latar (`POST /api/scan/start` + polling `GET /api/scan/status`) dengan progress bar persentase, kategori aktif, dan jumlah sampah terkumpul secara langsung.
- **Tab Riwayat**: Menyimpan catatan pembersihan nyata di `data/cleaning_history.json` lengkap dengan total ruang yang berhasil diselamatkan sepanjang masa.

### 7. 📶 Multi-Level Sorting, 🐘 File Raksasa, 📦 Dependencies & 🛡️ Alat Sistem Windows
- Sorting multi-kriteria, preset **Centang Pintar**, tombol **`Hapus >30hr`**, analisis **File Raksasa**, **Project Dependencies** (`node_modules`/`.venv`), serta **DISM WinSxS Cleanup** dan optimizer **`hiberfil.sys`**.

---

## 🔒 Jaminan Keamanan & Pencegahan Crash (Anti-Crash Guarantee)

1. **Proteksi Mutlak Direktori Sistem**: `C:\Windows\System32`, `C:\Windows\SysWOW64`, `C:\Windows\WinSxS`, `C:\Program Files`, `C:\Boot`, `System Volume Information`, serta root folder pengguna (`C:\Users\<User>`, `AppData\Local`, `AppData\Roaming`) diblokir secara keras dari penghapusan.
2. **Penghormatan Filter Khusus**: Kategori sensitif seperti `Windows\Explorer` hanya membersihkan `thumbcache_*.db` dan `iconcache_*.db`.
3. **Graceful File Lock Handling**: File yang sedang dipakai oleh Windows atau software aktif otomatis dilewati (*skipped*) tanpa crash.
4. **Simulasi Pembersihan (Dry Run) & Peringatan Konfirmasi**: Modal konfirmasi menampilkan peringatan bila pilihan Anda mengandung item `Perlu Review` atau `Risiko Tinggi`.

---

## 💻 Cara Menjalankan

1. **Klik dua kali** [`run.bat`](file:///e:/Codingan%20BARU/Scanning%20cache%20dan%20trash/run.bat) *(atau klik kanan -> **Run as administrator** untuk akses DISM WinSxS & Hibernation)*.
2. Atau jalankan via terminal:
   ```bash
   python app.py
   ```
3. Browser akan otomatis terbuka di `http://127.0.0.1:5231`.

---

## 🧪 Pengujian Otomatis
Jalankan seluruh *unit & API regression tests* berbasis `unittest` (100% Python stdlib):
```bash
python -m unittest discover -s tests -v
```

---

## 📁 Struktur Proyek
```text
Scanning cache dan trash/
├── app.py              # Server HTTP lokal, routing REST API, ScanJobManager & Multi-Threading
├── main.py             # Entry point runner
├── bench_scan.py       # Benchmark & verifikasi scanner + telemetry
├── run.bat             # 1-Click Windows Launcher dengan deteksi hak Admin
├── core/
│   ├── __init__.py
│   ├── analyzer.py     # Telemetri Windows (UserAssist/FeatureUsage/BAM), 5-Tier Safety, Win32+UWP & StartupAnalyzer
│   ├── cleaner.py      # Engine scanner paralel, Recycle Bin SHFileOperationW, Multi-Drive & Drill-Down Storage
│   ├── duplicates.py   # Detektor file duplikat 3-tahap (Size -> Partial Hash -> Streaming SHA-256)
│   └── history.py      # Logger riwayat pembersihan persisten (data/cleaning_history.json)
├── static/
│   ├── index.html      # Dashboard Web UI modern multi-tab + sub-view Startup & History
│   ├── style.css       # Styling Dark Mode, Glassmorphism, Progress Bar, Badge Keamanan & Pemakaian
│   └── app.js          # Logika frontend (async polling, multi-drive, drill-down, filtering, sorting, actions)
├── tests/              # Suite pengujian unit & HTTP API otomatis (unittest)
└── README.md           # Dokumentasi lengkap
```
