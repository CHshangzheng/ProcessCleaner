@echo off
chcp 65001 >nul
cd /d "%~dp0"

where python >nul 2>nul
if %errorlevel%==0 (
    python -m app.main
) else (
    echo [提示] 未在 PATH 找到 python。
    echo 请先安装 Python 3.10+，安装时勾选 "Add Python to PATH"，
    echo 或把下面这行改成你的 python 绝对路径后手动运行：
    echo     python -m app.main
    pause
)
