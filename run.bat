@echo off
title DiskPurge C: Advanced - Smart Windows Disk Optimizer
chcp 65001 >nul
cls

echo ======================================================================
echo           🚀 DISKPURGE C: ADVANCED v2.0 - WINDOWS DISK OPTIMIZER
echo ======================================================================
echo.

net session >nul 2>&1
if %ERRORLEVEL% == 0 (
    echo  [STATUS] Berjalan dengan HAK ADMINISTRATOR ^(Akses Sistem DISM Penuh^)
) else (
    echo  [STATUS] Berjalan dengan HAK STANDAR
    echo  [TIPS]   Untuk pembersihan sistem DISM / Hibernation, Anda dapat
    echo           klik tombol "Jadikan Admin" di dashboard atau klik kanan
    echo           run.bat lalu pilih "Run as administrator".
)
echo.
echo  Membuka dashboard interaktif pembersih Disk C...
echo  Browser Anda akan terbuka secara otomatis.
echo.
echo  Tekan Ctrl + C di jendela ini jika ingin mematikan aplikasi.
echo ======================================================================
echo.

python app.py
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [ERROR] Gagal menjalankan aplikasi dengan perintah 'python'.
    echo Mencoba perintah 'py'...
    py app.py
)

pause
