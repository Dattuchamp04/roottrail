@echo off
cd /d "%~dp0"
call build.bat || (pause & exit /b 1)
if not exist dnssec\root.anchor java -cp out roottrail.ZoneSigner zones dnssec
start "RootTrail 1 - Mini-Internet" cmd /k java -cp out roottrail.MiniInternet zones %*
timeout /t 2 /nobreak >nul
start "RootTrail 2 - Resolver" cmd /k java -cp out roottrail.Resolver
timeout /t 2 /nobreak >nul
start "" http://127.0.0.1:8053/
echo.
echo   RootTrail is running.  Try in this window:
echo     dig.bat www.bnmit.in
echo     dig.bat exam.vtu.ac.in +trace
echo     nslookup -port=1053 www.bnmit.in. 127.0.0.1
