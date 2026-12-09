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
    excludes=[
        # 纯 QWidget 程序，QML / Quick / 3D / PDF / 打印 / 数据库 / 网络全不用
        'PySide6.QtQml',
        'PySide6.QtQuick',
        'PySide6.QtQuickWidgets',
        'PySide6.QtQuickControls2',
        'PySide6.QtDesigner',
        'PySide6.QtPdf',
        'PySide6.QtPdfWidgets',
        'PySide6.QtTest',
        'PySide6.QtSql',
        'PySide6.QtNetwork',
        'PySide6.QtOpenGL',
        'PySide6.QtOpenGLWidgets',
        'PySide6.QtSvg',
        'PySide6.QtSvgWidgets',
        'PySide6.QtXml',
        'PySide6.QtDBus',
        'PySide6.QtBluetooth',
        'PySide6.QtMultimedia',
        'PySide6.QtWebEngineCore',
        'tkinter',
        'unittest',
        'lib2to3',
        'distutils',
        'setuptools',
        'pip',
        'pydoc_data',
    ],
    noarchive=False,
    optimize=0,
)

# 再按文件名剔掉体积大头里真正用不到的运行库：
#   opengl32sw.dll  20MB 软件 OpenGL（QWidget 光栅绘制不需要）
#   Qt6Quick / Qt6Qml / Qt6Pdf / Qt6Network / Qt6OpenGL / Qt6Designer
#   Qt6WebEngine* / avcodec 等多媒体
_DROP_SUFFIX = (
    'opengl32sw.dll',
    'qt6quick.dll', 'qt6qml.dll', 'qt6qmlmodels.dll', 'qt6quickcontrols2.dll',
    'qt6quicktemplates2.dll', 'qt6pdf.dll', 'qt6network.dll', 'qt6opengl.dll',
    'qt6designer.dll', 'qt6webenginecore.dll', 'qt6webenginewidgets.dll',
    'qt6multimedia.dll', 'qt6multimediawidgets.dll', 'qt6pdfwidgets.dll',
    'avcodec-63.dll', 'avformat-63.dll', 'avutil-61.dll', 'swresample-5.dll',
    'swscale-8.dll',
)
_DROP_PLUGINS = (
    'plugins\\imageformats\\qpdf',
    'plugins\\imageformats\\qtiff',
    'plugins\\imageformats\\qwebp',
    'plugins\\designer',
    'plugins\\qmltooling',
    'plugins\\renderers',
    'plugins\\networkinformation',
    'plugins\\tls',
)

def _keep(entry):
    name = entry[0].replace('/', '\\').lower()
    if name.endswith(_DROP_SUFFIX):
        return False
    for p in _DROP_PLUGINS:
        if p in name:
            return False
    return True

a.binaries = [b for b in a.binaries if _keep(b)]
a.datas = [d for d in a.datas if _keep(d)]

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
