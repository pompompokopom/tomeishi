# tests/reference/gate_drive.py
"""ネットワークドライブが応答するかを、短い時限つきで調べる。

切断中のドライブは最初の問い合わせに20秒ほどかかり、hook の制限時間を超えて、無関係な操作まで拒否になる。
応答がなければ、実体は調べず、文字の上のパスだけで判定する。
"""

from __future__ import annotations

import os
import threading
from functools import lru_cache

PROBE_SEC = 1.5
DRIVE_REMOTE = 4  # GetDriveTypeW の戻り値


def _is_remote(drive: str) -> bool:
    """ネットワーク上の場所か。通信はしない。"""
    if drive.startswith("\\\\"):
        return True
    import ctypes

    return ctypes.windll.kernel32.GetDriveTypeW(drive + "\\") == DRIVE_REMOTE


@lru_cache(maxsize=64)
def _answers(drive: str) -> bool:
    """時限内に応答したか。待ち続ける問い合わせは、daemon のスレッドに残して先へ進む。"""
    found: list[bool] = []
    probe = threading.Thread(target=lambda: found.append(os.path.exists(drive + "\\")), daemon=True)
    probe.start()
    probe.join(PROBE_SEC)
    return bool(found) and found[0]


def is_reachable(path: str) -> bool:
    """実体を調べてよい場所か。ローカルのドライブと相対パスは常に True。"""
    drive = os.path.splitdrive(path.replace("/", "\\"))[0].upper()
    return os.name != "nt" or not drive or not _is_remote(drive) or _answers(drive)
