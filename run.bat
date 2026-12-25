@echo off
title DiskPurge - Pembersih Cache dan Storage Windows
chcp 65001 >nul

set "NO_ELEVATE=0"
if /I "%~1"=="--no-elevate" set "NO_ELEVATE=1"

net session >nul 2>&1
if %ERRORLEVEL% EQU 0 goto :RUN_ADMIN

if "%NO_ELEVATE%"=="1" goto :RUN_STANDARD

echo Meminta izin Administrator melalui UAC agar pembersihan sistem, DISM, DriverStore, dan cache lintas disk berjalan penuh...
powershell -NoProfile -ExecutionPolicy Bypass -Command "Start-Process -FilePath '%~f0' -Verb RunAs" >nul 2>&1
if %ERRORLEVEL% EQU 0 (
    exit /b 0
)

echo.
echo [PERINGATAN] Izin Administrator dibatalkan atau gagal diperoleh.
echo Beberapa cache sistem (DISM WinSxS, Delivery Optimization, Windows Logs, DriverStore) tidak dapat dihapus tanpa hak Administrator.
choice /C YN /N /M "Tetap jalankan dalam mode pengguna standar? [Y/N]: "
if errorlevel 2 exit /b 1
goto :RUN_STANDARD

:RUN_ADMIN
cls
echo ======================================================================
echo   DISKPURGE - PEMBERSIH CACHE & ANALISIS STORAGE WINDOWS
echo   Status Akses: ADMINISTRATOR AKTIF (Akses Penuh Semua Disk & Sistem)
echo ======================================================================
echo.
goto :LAUNCH_APP

:RUN_STANDARD
cls
echo ======================================================================
echo   DISKPURGE - PEMBERSIH CACHE & ANALISIS STORAGE WINDOWS
echo   Status Akses: PENGGUNA STANDAR (Terbatas - klik tombol Admin di UI)
echo ======================================================================
echo.

:LAUNCH_APP
cd /d "%~dp0"
echo Membuka dashboard web lokal di browser...
echo Tekan Ctrl + C di jendela ini untuk menghentikan aplikasi.
echo.

python app.py --no-elevate %*
if %ERRORLEVEL% NEQ 0 (
    echo.
    echo [INFO] Perintah 'python' gagal, mencoba 'py'...
    py app.py --no-elevate %*
)

pause
