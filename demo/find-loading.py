"""Finds the stretches of a recorded clip where the page is still loading (empty or grey).

For each frame it measures how much the main area of the page varies (the standard deviation
of its brightness, from ffmpeg's signalstats). An empty or loading page is almost flat, so a run
of flat frames is a loading screen. Run:
    python demo/find-loading.py <ffmpeg bin folder> [clip names]
"""

import re
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BIN = Path(sys.argv[1])
FPS = 10
FLAT = 9.0  # a page with real content varies far more than this
MENU_DARK = 120  # the menu of a loaded page has white text
MIN_RUN = 0.4  # seconds: shorter flat moments are left alone


def stats(clip: Path, crop: str, key: str) -> dict[float, float]:
    """One signalstats value per sampled frame of an area of the page."""
    out = subprocess.run(
        [str(BIN / "ffmpeg.exe"), "-hide_banner", "-i", str(clip), "-vf",
         f"fps={FPS},crop={crop},signalstats,metadata=print:file=-", "-f", "null", "-"],
        capture_output=True, text=True, check=True).stdout  # fmt: skip
    values, t = {}, None
    for line in out.splitlines():
        if m := re.search(r"pts_time:([\d.]+)", line):
            t = float(m.group(1))
        elif t is not None and (m := re.search(rf"lavfi\.signalstats\.{key}=([\d.]+)", line)):
            values[t] = float(m.group(1))
    return values


def variation(clip: Path) -> list[tuple[float, bool]]:
    """(time, is it loading) per sampled frame.

    Loading means: the main area is nearly flat (empty, or only grey placeholder bars) and the left
    menu, which every loaded dashboard page shows, has no bright text either.
    """
    high = stats(clip, "1000:620:270:90", "YHIGH")
    low = stats(clip, "1000:620:270:90", "YLOW")
    menu = stats(clip, "240:700:0:10", "YMAX")
    return [(t, high[t] - low[t] < FLAT and menu.get(t, 255) < MENU_DARK) for t in sorted(high) if t in low]


def loading(clip: Path) -> list[tuple[float, float]]:
    """Runs of flat frames, as (start, end) in seconds."""
    runs, start, last = [], None, 0.0
    for t, flat in variation(clip):
        if flat:
            start = t if start is None else start
        elif start is not None:
            if t - start >= MIN_RUN:
                runs.append((round(start, 2), round(t, 2)))
            start = None
        last = t
    if start is not None and last + 1 / FPS - start >= MIN_RUN:
        runs.append((round(start, 2), round(last + 1 / FPS, 2)))
    return runs


if __name__ == "__main__":
    names = sys.argv[2:] or [p.stem for p in sorted((HERE / "clips").glob("*.webm"))]
    for name in names:
        print(name, loading(HERE / "clips" / f"{name}.webm"))
