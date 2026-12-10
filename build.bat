@echo off
cd /d "%~dp0"
if not exist out mkdir out
echo Compiling RootTrail...
javac -d out src\roottrail\*.java
if errorlevel 1 (echo BUILD FAILED - is a JDK 17+ installed and on PATH?& exit /b 1)
copy /Y src\dashboard.html out\ >nul
echo Build OK.
