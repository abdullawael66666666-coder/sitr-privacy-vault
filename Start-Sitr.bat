@echo off
setlocal
cd /d "%~dp0"
title Sitr - Offline Privacy Vault

rem Prefer the Python launcher (py -3); fall back to python on PATH.
where py >nul 2>nul
if %ERRORLEVEL%==0 (
    py -3 -m sitr serve %*
    goto :done
)

where python >nul 2>nul
if %ERRORLEVEL%==0 (
    python -m sitr serve %*
    goto :done
)

echo.
echo Sitr could not start: Python was not found on this computer.
echo.
echo Sitr needs Python 3.11 or newer. Please install it from:
echo     https://www.python.org/downloads/
echo During installation, tick "Add python.exe to PATH",
echo then double-click Start-Sitr.bat again.
echo.
pause
exit /b 1

:done
if %ERRORLEVEL% neq 0 (
    echo.
    echo Sitr exited with an error. If this mentions a missing module or
    echo an old Python version, install Python 3.11 or newer from
    echo https://www.python.org/downloads/ and try again.
    echo.
    pause
)
endlocal
