@echo off
setlocal
cd /d "%~dp0"

rem Optional: MinGW runtime DLLs for a locally built kestrel.exe (CGO/SQLite).
if exist "C:\mingw-ucrt\mingw64\bin" set "PATH=C:\mingw-ucrt\mingw64\bin;%PATH%"

if not exist "config.yaml" if exist "config.example.yaml" copy /Y "config.example.yaml" "config.yaml" >nul

if not exist "kestrel.exe" (
  echo kestrel.exe not found in "%~dp0".
  echo Build it first from this directory with: go build -o kestrel.exe ./cmd/server
  echo See INSTALL.md for prerequisites (Go 1.26+ and a C compiler for CGO/SQLite).
  exit /b 1
)

".\kestrel.exe" -config config.yaml %* > kestrel-server.log 2>&1
