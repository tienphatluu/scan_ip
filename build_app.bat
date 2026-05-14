@echo off
REM Di chuyển vào thư mục chứa scan_ip.py
cd /d E:\TAI_LIEU\AI\scanip_app

REM Xóa build cũ (tùy chọn, để tránh rác)
rmdir /s /q build
rmdir /s /q dist
del scan_ip.spec

REM Build lại scan_ip.exe bằng PyInstaller
python -m PyInstaller --noconsole --onefile scan_ip.py

REM Copy file exe ra thư mục chính
copy dist\scan_ip.exe scan_ip.exe

echo ============================================
echo Build hoàn tất! File scan_ip.exe đã sẵn sàng.
echo Bạn có thể chạy trực tiếp bằng scan_ip.exe
echo ============================================
pause
