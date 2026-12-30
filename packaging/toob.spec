# PyInstaller recipe for TOOB.exe (used by build_exe.bat)
import os
from PyInstaller.utils.hooks import collect_data_files

root = os.path.dirname(SPECPATH)

a = Analysis(
    [os.path.join(root, "backend", "server.py")],
    pathex=[os.path.join(root, "backend")],
    datas=[(os.path.join(root, "frontend"), "frontend"), (os.path.join(root, "LICENSE"), ".")] + collect_data_files("tzdata"),
    hiddenimports=["scapy.all", "webview.platforms.winforms", "webview.platforms.edgechromium", "clr"],
    excludes=["webview.platforms.qt", "webview.platforms.gtk", "webview.platforms.cef", "webview.platforms.cocoa", "webview.platforms.android", "PyQt5", "PyQt6", "PySide6", "gi", "tkinter", "matplotlib", "IPython", "numpy", "pytest", "stix2"],
)
pyz = PYZ(a.pure)
exe = EXE(pyz, a.scripts, a.binaries, a.datas, name="TOOB", console=False, upx=False,
          icon=os.path.join(root, "packaging", "toob.ico"))
