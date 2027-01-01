@echo off
rem PacketPulse launcher
setlocal

rem edit these three if your paths differ
if not defined QT_DIR set "QT_DIR=C:\Qt\6.8.3\mingw_64"
if not defined MINGW_DIR set "MINGW_DIR=C:\Qt\Tools\mingw1310_64"
if not defined MYSQL_DIR set "MYSQL_DIR=C:\Program Files\MySQL\MySQL Server 8.4"

rem find Qt if the default is wrong
if not exist "%QT_DIR%\bin\Qt6Core.dll" (
    for /d %%D in ("C:\Qt\6.*") do (
        if exist "%%D\mingw_64\bin\Qt6Core.dll" set "QT_DIR=%%D\mingw_64"
    )
)
if not exist "%MINGW_DIR%\bin" (
    for /d %%D in ("C:\Qt\Tools\mingw*_64") do set "MINGW_DIR=%%D"
)

rem find the built exe
set "APP_DIR="
for %%B in (cmake-build-release cmake-build-relwithdebinfo cmake-build-debug build) do (
    if not defined APP_DIR if exist "%~dp0%%B\PacketPulse.exe" set "APP_DIR=%~dp0%%B"
)
if not defined APP_DIR (
    echo PacketPulse.exe not found. Build the project in CLion first.
    pause
    exit /b 1
)

set "PATH=%APP_DIR%;%QT_DIR%\bin;%MINGW_DIR%\bin;%MYSQL_DIR%\lib;%MYSQL_DIR%\bin;%PATH%"
set "QT_PLUGIN_PATH=%APP_DIR%;%QT_DIR%\plugins"

echo App:   %APP_DIR%
echo Qt:    %QT_DIR%
echo MySQL: %MYSQL_DIR%

if not exist "%APP_DIR%\sqldrivers\qsqlmysql.dll" if not exist "%QT_DIR%\plugins\sqldrivers\qsqlmysql.dll" (
    echo WARNING: qsqlmysql.dll not found. Use QODBC or build QMYSQL, see README.md
)
if not exist "%APP_DIR%\libmysql.dll" if not exist "%MYSQL_DIR%\lib\libmysql.dll" (
    echo WARNING: libmysql.dll not found. QMYSQL will say "Driver not loaded".
)

start "" /D "%APP_DIR%" "%APP_DIR%\PacketPulse.exe"
endlocal
