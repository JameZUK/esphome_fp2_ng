"""The download loop of Aqara's stock updater, as its code does it (0x400e9918, 0x400e98c4 and
0x400e9504 in stock 1.3.3; the same bytes in 1.3.2 and 1.3.6)."""

from __future__ import annotations

from typing import Callable

CHUNK = 10240
MAX_DOWNLOADS = 10


class StockUpdater:
    def __init__(self, file_size: int) -> None:
        self.file_size = file_size
        self.flash = bytearray()
        self.progress: list[int] = []  # what it recorded
        self.downloads = 0

    def _take(self, body: bytes) -> None:
        for pos in range(0, len(body), CHUNK):
            end = min(pos + CHUNK, len(body))
            if end <= len(self.flash):
                continue  # already in flash from an earlier download: not even counted as progress
            percent = end * 100 // self.file_size
            if percent > (self.progress[-1] if self.progress else 0) + 9:
                self.progress.append(percent)
            self.flash += body[max(pos, len(self.flash)):end]

    def run(self, fetch: Callable[[], bytes]) -> bytes:
        while self.downloads < MAX_DOWNLOADS:
            self.downloads += 1
            self._take(fetch())
            if self.progress and self.progress[-1] == 100:
                break
        return bytes(self.flash)
