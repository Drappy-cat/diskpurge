# 🚀 DiskPurge C: Advanced v3.0 — Smart Safety, Usage & Windows Storage Optimizer

Aplikasi cerdas, mendalam, dan aman berbasis Web Dashboard lokal untuk memindai, memilah, dan membersihkan sampah, cache, software jarang dipakai, dan file-file raksasa di **Local Disk (C:)** Windows.

Dilengkapi **5-Tier Safety Classifier** dan **Windows Usage Telemetry Engine** agar Anda selalu tahu secara presisi mana file/software yang **100% aman dihapus vs berisiko**, serta mana yang **sering dipakai vs jarang/lama tidak digunakan**.

---

## ✨ Fitur Unggulan v3.0 Smart Intelligence

### 1. 🛡️ Pemilahan Keamanan Multi-Tier (5-Tier Safety Classifier)
Setiap kategori sampah, file besar, folder sistem, maupun software terpasang otomatis diklasifikasikan dan dijelaskan dampaknya:
- 🟢 **Sangat Aman (Nol Risiko)**: Sampah temporer murni (`%TEMP%`, `Windows\Temp`, `DirectX/GPU Shader Cache`, `thumbcache_*.db`, `Crash Dumps`, `Windows Update Download`, `Logs CBS/DISM`).
- 🔵 **Aman (Cache / Dormant)**: Cache aplikasi & developer (`npm-cache`, `pip`, `.gradle`, `VS Code`, `Antigravity`, `Go`, `Playwright`, `Rust Cargo`, browser cache, Discord/Spotify/Canva/Figma/Zoom) serta installer lama di Downloads atau software non-sistem yang tidak pernah dipakai.
- 🟡 **Perlu Review**: Recycle Bin, proyek yang baru saja diedit, arsip ZIP, video lama, dan software produktivitas yang sesekali dipakai.
- 🟠 **Risiko Tinggi**: Dokumen pribadi (`.pdf`, `.docx`, `.xlsx`, `.psd`, source code, database), file baru dipakai, dan software yang sering Anda gunakan sehari-hari.
- 🔴 **Sistem / Jangan Hapus**: Folder inti (`System32`, `WinSxS`, `Program Files`) serta runtime/driver vital (Visual C++ Redistributable, .NET Runtime, Driver GPU/Audio, Windows SDK). Dilindungi secara absolut agar Windows tidak crash.

### 2. 📊 Deteksi Frekuensi Pemakaian Nyata (Windows Usage Telemetry)
Membaca telemetri bawaan Windows secara *read-only* (**Tasklist proses aktif**, **UserAssist**, **FeatureUsage AppSwitched / AppLaunch**, dan **umur modifikasi file**) untuk mengelompokkan software dan file:
- 🔥 **Sering Dipakai**: Sedang berjalan atau aktif dibuka/difokuskan dalam beberapa hari terakhir.
- ⚡ **Sesekali Dipakai**: Digunakan dalam 8–30 hari terakhir.
- 💤 **Jarang Dipakai**: Tidak aktif selama 31–90 hari.
- 🕸️ **Lama Tidak Dipakai / Belum Pernah**: Tidak aktif >90 hari atau belum pernah tercatat dibuka.

> **Hapus Cache Usang Saja (`>30 Hari`)**: Di setiap kategori cache yang bercampur antara file baru dan file lama, tersedia tombol khusus **`Hapus >30hr`** untuk membersihkan cache usang saja sementara cache aktif terbaru tetap dipertahankan.

### 3. 📱 Tab Software & Pemakaian (Installed App Intelligence)
- Memindai software terpasang dari Windows Registry beserta ukuran dan lokasi drive (`C:` vs `D:`/`E:`).
- Menampilkan bukti aktivitas nyata (misalnya: *"Sedang berjalan • 255x dibuka • 5.4 jam fokus"* vs *"Tidak pernah tercatat dibuka"*).
- Memisahkan software **🔵 Kandidat Aman Uninstall di C:** dari **🔴 Runtime/Driver Sistem (Dilindungi)** dan **🟠 Software Sering Dipakai**.
- Tombol aman **Apps Settings** membuka menu resmi *Windows Installed Apps* agar proses uninstall dilakukan bersih oleh Windows.

### 4. 📶 Multi-Level Sorting & Centang Pintar
- Urutkan berdasarkan: **Ukuran**, **Tingkat Keamanan**, **Frekuensi Pemakaian (Paling Jarang / Sering)**, **Tanggal Modifikasi**, **Nama**, atau **Jumlah File**.
- Preset **Centang Pintar**:
  - 🟢 Hanya `"Sangat Aman"` (Nol Risiko)
  - 🧹 Aman + Jarang/Lama Dipakai
  - 🕸️ File Usang (`>30 Hari`) yang Aman
  - Berdasarkan ambang ukuran (`>= 100 MB`, `>= 50 MB`, `>= 10 MB`, `>= 1 MB`, `Top 25/50/100 Terbesar`).

### 5. 🐘 File Raksasa, 📦 Project Dependencies, 🌳 Alokasi Disk C:, & 🛡️ Alat Sistem
- **File Raksasa & Installer**: Membedakan installer lama di Downloads (`🔵 Aman`) dari dokumen/video aktif (`🟠 Risiko`).
- **Project Dependencies**: Mengecek kapan folder kode sumber proyek terakhir diedit untuk membedakan `node_modules`/`.venv` proyek aktif vs proyek terbengkalai.
- **Alokasi Disk C:**: Grafik penggunaan folder root & profil pengguna lengkap dengan label keamanan.
- **Alat Sistem Windows**: DISM WinSxS Cleanup (`StartComponentCleanup`), Optimizer Hibernation (`hiberfil.sys`), Windows Disk Cleanup (`cleanmgr`), dan eskalasi Admin UAC.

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

## 📁 Struktur Proyek
```text
Scanning cache dan trash/
├── app.py             # Server HTTP lokal, routing REST API, & Multi-Threading
├── main.py            # Entry point runner
├── bench_scan.py      # Benchmark & verifikasi scanner + telemetry
├── run.bat            # 1-Click Windows Launcher dengan deteksi hak Admin
├── core/
│   ├── __init__.py
│   ├── analyzer.py    # Engine Telemetri Pemakaian Windows, 5-Tier Safety & Software Analyzer
│   └── cleaner.py     # Engine scanner paralel, DISM, Hibernation, Storage & Safe Cleaner
├── static/
│   ├── index.html     # Dashboard Web UI modern dengan 6 mode tampilan
│   ├── style.css      # Styling Dark Mode, Glassmorphism, Badge Keamanan & Pemakaian
│   └── app.js         # Logika interaktif frontend (filtering, sorting, smart check, actions)
└── README.md          # Dokumentasi lengkap
```
