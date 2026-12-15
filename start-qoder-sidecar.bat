@echo off
rem Start Qoder sidecar (OpenAI-compatible) on 127.0.0.1:8791
rem NOTE 1: must run python.exe (not pythonw.exe). Under pythonw there is no
rem stderr, the request handler aborts while logging, and every request gets
rem an empty reply -> the gateway reports 502 / WinError 10061.
rem NOTE 2: qoder.com.cn decides "region capacity" by the source IP. Python's
rem urllib falls back to the WinINET system proxy (QuickQ 127.0.0.1:8800) when
rem the env vars are unset, which exits from a foreign IP and makes every model
rem fail with 403 RESOURCE_LIMIT. NO_PROXY=* forces a direct local connection.
setlocal
cd /d "%~dp0"
set "TMP=D:\dsh\tmp"
set "TEMP=D:\dsh\tmp"
set "HTTP_PROXY="
set "HTTPS_PROXY="
set "ALL_PROXY="
set "http_proxy="
set "https_proxy="
set "NO_PROXY=*"
set "no_proxy=*"
if not exist "%TMP%" mkdir "%TMP%" >nul 2>&1
start "" /b "%~dp0python\python.exe" "%~dp0qoder_sidecar.py" --port 8791 1>>"%~dp0qoder-sidecar.out.log" 2>>"%~dp0qoder-sidecar.err.log"
endlocal
