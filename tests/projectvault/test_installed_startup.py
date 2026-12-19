#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-only

import ctypes
from ctypes import wintypes
import os
from pathlib import Path
import subprocess
import sys
import time


def close_window(pid):
    user32 = ctypes.WinDLL("user32", use_last_error=True)
    callback_type = ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
    user32.EnumWindows.argtypes = (callback_type, wintypes.LPARAM)
    user32.GetWindowThreadProcessId.argtypes = (wintypes.HWND, ctypes.POINTER(wintypes.DWORD))
    user32.PostMessageW.argtypes = (wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)

    @callback_type
    def callback(window, _argument):
        owner = wintypes.DWORD()
        user32.GetWindowThreadProcessId(window, ctypes.byref(owner))
        if owner.value == pid:
            user32.PostMessageW(window, 0x0010, 0, 0)
        return True

    user32.EnumWindows(callback, 0)


def check(executable, profile):
    environment = dict(os.environ)
    environment["QT_QPA_PLATFORM"] = "windows"
    environment.pop("QT_PLUGIN_PATH", None)
    startup = subprocess.STARTUPINFO()
    startup.dwFlags |= subprocess.STARTF_USESHOWWINDOW
    startup.wShowWindow = 0
    with subprocess.Popen(
        [str(executable), "--data-directory", str(profile)],
        env=environment,
        cwd=executable.parent,
        startupinfo=startup,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    ) as process:
        try:
            lock = profile / "vaultwerk.instance"
            for _ in range(80):
                if process.poll() is not None:
                    raise RuntimeError("The installed executable exited during startup.")
                if lock.is_file() and lock.read_bytes().splitlines()[:1] == [str(process.pid).encode("ascii")]:
                    break
                time.sleep(0.125)
            else:
                raise RuntimeError("The installed executable never opened the test profile.")
            print("The installed Windows executable opened the isolated vault profile.")
        finally:
            close_window(process.pid)
            try:
                _, stderr = process.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                process.terminate()
                _, stderr = process.communicate(timeout=5)
            if stderr:
                print(stderr.decode(errors="replace"), file=sys.stderr)


if __name__ == "__main__":
    program = Path(sys.argv[1]).resolve(strict=True)
    target = Path(sys.argv[2]).resolve()
    if target.exists():
        raise SystemExit("Use a new directory for the installed startup test.")
    check(program, target)
