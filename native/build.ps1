# build.ps1 — 重新编译 C++ 加速核心 fastcore.dll
# 前置：本机有 msys64（g++ 在 E:\msys64\ucrt64\bin）
# 用法：在 PowerShell 里执行   & .\native\build.ps1

$ErrorActionPreference = "Stop"

# 优先用本机 msys64 路径；找不到就回退到 PATH 里的 g++。
$mingw = "E:\msys64\ucrt64\bin"
if (-not (Test-Path (Join-Path $mingw "g++.exe"))) {
    $mingw = ""
}
if ($mingw) {
    $env:PATH = "$mingw;" + $env:PATH
}
$gxx = if ($mingw) { Join-Path $mingw "g++.exe" } else { "g++" }
if (-not (Get-Command $gxx -ErrorAction SilentlyContinue)) {
    Write-Host "找不到 g++：请安装 MSYS2 ucrt64 工具链，或把 mingw bin 目录加到 PATH。" -ForegroundColor Red
    exit 1
}

$root = Split-Path -Parent $PSScriptRoot
$src = Join-Path $PSScriptRoot "fastcore.cpp"
$out = Join-Path $root "app\fastcore.dll"

# -static 是关键：避免依赖 libstdc++-6.dll / libgcc_s_seh-1.dll，
# 只保留 Windows 自带的 UCRT，放到别的电脑也能直接加载。
& $gxx -O2 -shared -s -static -static-libgcc -static-libstdc++ -o $out $src -lpsapi

if ($LASTEXITCODE -ne 0) {
    Write-Host "编译失败" -ForegroundColor Red
    exit $LASTEXITCODE
}

Write-Host "编译完成：$out" -ForegroundColor Green
Write-Host "大小 $([math]::Round((Get-Item $out).Length / 1KB, 0)) KB"

# 检查依赖，确认没有第三方运行时
& (Join-Path $mingw "objdump.exe") -p $out |
    Select-String "DLL Name"
