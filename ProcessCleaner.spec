# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_submodules

hiddenimports = []
hiddenimports += collect_submodules('app')


a = Analysis(
    ['E:/temp_cpp/pcbuild/run.py'],
    pathex=[],
    binaries=[('E:/temp_cpp/pcbuild/app/fastcore.dll', '.')],
    datas=[('E:/temp_cpp/pcbuild/app/icons/app.ico', 'app/icons'),
           ('E:/temp_cpp/pcbuild/app/drivers/PCKiller.sys', 'drivers'),
           ('E:/temp_cpp/pcbuild/app/drivers/ca.crt', 'drivers'),
           ('E:/temp_cpp/pcbuild/app/drivers/publisher.crt', 'drivers'),
           ('E:/temp_cpp/pcbuild/app/assets/donate_wx.png', 'app/assets'),
           ('E:/temp_cpp/pcbuild/app/assets/char_doubao.png', 'app/assets'),
           ('E:/temp_cpp/pcbuild/app/assets/char_whale.png', 'app/assets')],
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='后台进程处理器',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    upx_exclude=[],
    icon='E:/temp_cpp/pcbuild/app/icons/app.ico',
    version='E:/temp_cpp/pcbuild/version_info.txt',
    runtime_tmpdir=None,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
    uac_admin=True,
)
