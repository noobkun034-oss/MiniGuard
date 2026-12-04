@echo off
setlocal
cd /d "%~dp0"
set "CSC32=%WINDIR%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
set "CSC64=%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
set "REFS=/r:System.Windows.Forms.dll /r:System.Drawing.dll /r:System.Core.dll /r:System.IO.Compression.dll /r:System.IO.Compression.FileSystem.dll"
if not exist "%CSC32%" (
  echo csc.exe x86 not found: %CSC32%
  pause
  exit /b 1
)
if not exist dist mkdir dist
echo [x86] building...
"%CSC32%" /nologo /target:winexe /platform:x86 /optimize+ /out:dist\MiniGuard_x86.exe %REFS% Program.cs
if exist "%CSC64%" (
  echo [x64] building...
  "%CSC64%" /nologo /target:winexe /platform:x64 /optimize+ /out:dist\MiniGuard_x64.exe %REFS% Program.cs
) else (
  echo x64 csc.exe not found - skipped
)
copy /y signatures.txt dist\ >nul
copy /y blocklist.txt dist\ >nul
copy /y feeds.txt dist\ >nul
copy /y hashfeeds.txt dist\ >nul
copy /y exclusions.txt dist\ >nul
echo.
echo Done. Check the dist folder.
pause
