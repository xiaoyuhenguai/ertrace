@echo off
rem Build ertrace for all three targets with the portable Go toolchain.
rem Usage: build.cmd [version]
rem Output: dist\ertrace.exe (windows/amd64), dist\ertrace-linux-amd64, dist\ertrace-linux-arm64
setlocal EnableDelayedExpansion

set "VER=%~1"
if "%VER%"=="" set "VER=0.2.1"

rem Portable toolchain first (no registry, no admin, %USERPROFILE%\.zcode\tools\go1.27.5).
if exist "%USERPROFILE%\.zcode\tools\go1.27.5\go\bin\go.exe" (
  set "GOROOT=%USERPROFILE%\.zcode\tools\go1.27.5\go"
  set "PATH=%USERPROFILE%\.zcode\tools\go1.27.5\go\bin;%PATH%"
)
where go >nul 2>nul
if errorlevel 1 (
  echo [build] Go toolchain not found. Install Go 1.26+ or unpack the portable copy to %%USERPROFILE%%\.zcode\tools\go1.27.5\go
  exit /b 1
)

set "GOTOOLCHAIN=local"
set "CGO_ENABLED=0"
set "GOPROXY=off"
if "%GOCACHE%"=="" set "GOCACHE=%USERPROFILE%\.zcode\tools\gocache"
if "%GOPATH%"=="" set "GOPATH=%USERPROFILE%\.zcode\tools\gopath"
set "LDFLAGS=-s -w -X ertrace/internal/cli.Version=%VER%"

pushd "%~dp0"
if not exist dist mkdir dist

echo [build] version %VER%
echo [build] windows/amd64
set "GOOS=windows"
set "GOARCH=amd64"
go build -trimpath -ldflags "%LDFLAGS%" -o "dist\ertrace.exe" . || goto :fail
echo [build] linux/amd64
set "GOOS=linux"
set "GOARCH=amd64"
go build -trimpath -ldflags "%LDFLAGS%" -o "dist\ertrace-linux-amd64" . || goto :fail
echo [build] linux/arm64
set "GOOS=linux"
set "GOARCH=arm64"
go build -trimpath -ldflags "%LDFLAGS%" -o "dist\ertrace-linux-arm64" . || goto :fail

fc /b "dist\ertrace-linux-amd64" "dist\ertrace-linux-arm64" >nul 2>nul
if not errorlevel 1 (
  echo [build] ERROR: arm64 binary is identical to amd64 - GOARCH did not take effect
  exit /b 1
)

echo [build] done:
dir /b dist
popd
endlocal
exit /b 0

:fail
echo [build] FAILED
popd
endlocal
exit /b 1
