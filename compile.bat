@echo off
echo Compiling Brawlhalla Ping Overlay...
g++ main.cpp -o BrawlPing.exe -static -lws2_32 -liphlpapi -lgdi32 -luser32 -static-libgcc -static-libstdc++
if %errorlevel% neq 0 (
    echo Compilation Failed!
    pause
    exit /b %errorlevel%
)
echo Compilation Successful!
echo Run BrawlPing.exe as Administrator (required for Ping/Process Access).
pause
