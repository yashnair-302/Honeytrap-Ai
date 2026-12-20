"""Builds demo/honeytrap-ai-demo-v3.mp4 from the recorded clips and the version 3 voice-over.

Each scene's clips are joined, then fitted to its narration: a longer recording is sped up
(at most 3 times), a shorter one holds its last frame. Run:
    python demo/assemble-v3.py [path to the ffmpeg bin folder]
"""

import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BIN = Path(sys.argv[1]) if len(sys.argv) > 1 else None
FFMPEG = str(BIN / "ffmpeg.exe") if BIN else "ffmpeg"
FFPROBE = str(BIN / "ffprobe.exe") if BIN else "ffprobe"
FONT = "C\\:/Windows/Fonts/segoeuib.ttf"
GAP = 0.7  # quiet after each scene's narration
CARD = 3.0

# (narration, [(clip, start, end)]): end None means to the end of the clip.
SCENES = [
    ("scene1.mp3", [("overview", 1.5, None)]),
    ("scene2.mp3", [("connect", 1.5, 11)]),
    ("scene3.mp3", [("connect", 11, None), ("blueprint", 1.5, 20)]),
    ("scene4.mp3", [("twins", 2, 14.5), ("twins", 20, 22.5), ("twins", 26.5, None)]),
    ("scene5.mp3", [("attack", 1.5, None)]),
    ("scene6.mp3", [("investigation", 1.5, None)]),
    ("scene7.mp3", [("fix", 1.5, None)]),
    ("scene8.mp3", [("decide", 1.5, None)]),
    ("scene9.mp3", [("learning", 1.5, None)]),
    ("scene10.mp3", [("architecture", 0, None)]),
]


def run(*args: str) -> str:
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


def length(path: Path) -> float:
    return float(run(FFPROBE, "-v", "error", "-show_entries", "format=duration", "-of", "csv=p=0", str(path)))


def card(path: Path, title: str, subtitle: str) -> None:
    text = (
        f"drawtext=fontfile='{FONT}':text='{title}':fontcolor=#F5B50A:fontsize=72:x=(w-text_w)/2:y=(h-text_h)/2-40,"
        f"drawtext=fontfile='{FONT}':text='{subtitle}':fontcolor=white:fontsize=32:x=(w-text_w)/2:y=(h-text_h)/2+50"
    )
    run(FFMPEG, "-y", "-loglevel", "error", "-f", "lavfi", "-i", f"color=c=#0B1020:s=1280x720:d={CARD}:r=30", "-f", "lavfi", "-i", f"anullsrc=r=44100:cl=stereo:d={CARD}",
        "-vf", text, "-shortest", "-c:v", "libx264", "-pix_fmt", "yuv420p", "-c:a", "aac", str(path))  # fmt: skip


def scene(index: int, voice: str, parts: list[tuple[str, float, float | None]], work: Path) -> Path:
    pieces = []
    for n, (clip, start, end) in enumerate(parts):
        piece = work / f"s{index}-{n}.mp4"
        cut = ["-ss", str(start)] + (["-to", str(end)] if end is not None else [])
        run(FFMPEG, "-y", "-loglevel", "error", "-i", str(HERE / "clips" / f"{clip}.webm"), *cut, "-an", "-vf", "fps=30,scale=1280:720,format=yuv420p", "-c:v", "libx264", "-crf", "18", str(piece))
        pieces.append(piece)
    joined = work / f"s{index}-joined.mp4"
    listing = work / f"s{index}.txt"
    listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in pieces), encoding="utf8")
    run(FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c", "copy", str(joined))

    audio = HERE / "voiceover-v3" / voice
    target = length(audio) + GAP
    have = length(joined)
    factor = min(3.0, max(1.0, have / target))
    hold = max(0.0, target - have / factor)
    video = f"setpts=PTS/{factor:.4f},tpad=stop_mode=clone:stop_duration={hold:.3f}"
    out = work / f"scene{index}.mp4"
    run(FFMPEG, "-y", "-loglevel", "error", "-i", str(joined), "-i", str(audio), "-filter_complex",
        f"[0:v]{video},trim=duration={target:.3f}[v];[1:a]apad=whole_dur={target:.3f}[a]", "-map", "[v]", "-map", "[a]",
        "-c:v", "libx264", "-crf", "18", "-pix_fmt", "yuv420p", "-c:a", "aac", "-ar", "44100", "-ac", "2", str(out))  # fmt: skip
    print(f"scene {index}: recorded {have:.1f}s, narration {target:.1f}s, sped up x{factor:.2f}, held {hold:.1f}s")
    return out


def main() -> None:
    work = HERE / "build-v3"
    work.mkdir(exist_ok=True)
    card(work / "intro.mp4", "HONEYTRAP AI", "Let attackers show you the weak spot. Then fix it.")
    card(work / "outro.mp4", "HONEYTRAP AI", "Decoys, AI agents and tested fixes, on AWS")
    parts = [work / "intro.mp4"] + [scene(i + 1, voice, clips, work) for i, (voice, clips) in enumerate(SCENES)] + [work / "outro.mp4"]
    listing = work / "all.txt"
    listing.write_text("".join(f"file '{p.as_posix()}'\n" for p in parts), encoding="utf8")
    out = HERE / "honeytrap-ai-demo-v3.mp4"
    run(FFMPEG, "-y", "-loglevel", "error", "-f", "concat", "-safe", "0", "-i", str(listing), "-c:v", "libx264", "-crf", "20", "-pix_fmt", "yuv420p", "-c:a", "aac", "-b:a", "160k", "-movflags", "+faststart", str(out))
    print(f"{out} ({length(out):.1f} seconds)")


if __name__ == "__main__":
    main()
