"""Record the generated report in headless Chromium and turn it into a GIF.

    trailhound demo site
    python scripts/report_gif.py site/report.html docs/assets/report.gif

Scrolls summary -> timeline -> attack graph (clicks a node) -> revoke list, records a
video with Playwright, then converts it with ffmpeg using a generated palette. Needs
`playwright install chromium` and ffmpeg on PATH (or FFMPEG=/path/to/ffmpeg).
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import Page, sync_playwright

WIDTH, HEIGHT = 1280, 760


def scroll_to(page: Page, section: str, pause: int = 1600) -> None:
    page.evaluate(f"document.getElementById('{section}').scrollIntoView({{behavior: 'instant'}})")
    page.wait_for_timeout(pause)


def record(report: Path, video_dir: Path) -> Path:
    with sync_playwright() as p:
        browser = p.chromium.launch()
        ctx = browser.new_context(
            viewport={"width": WIDTH, "height": HEIGHT},
            color_scheme="dark",
            record_video_dir=str(video_dir),
            record_video_size={"width": WIDTH, "height": HEIGHT},
        )
        page = ctx.new_page()
        page.goto(report.as_uri(), wait_until="networkidle")
        page.wait_for_function("window.cytoscape !== undefined && window.vis !== undefined && window.__cy")
        page.wait_for_timeout(1800)
        scroll_to(page, "killchain", 2200)
        scroll_to(page, "timeline-sec", 1200)
        # Click the first attacker event on the timeline to open its details.
        page.evaluate("window.scrollBy({top: 120, behavior: 'smooth'})")
        page.wait_for_timeout(900)
        dots = page.locator("#timeline .vis-item.ev-fail")
        if dots.count():
            dots.first.click(force=True)
            page.wait_for_timeout(1500)
        scroll_to(page, "graph-sec", 1400)
        # Click the seed key node in the attack graph.
        pos = page.evaluate(
            """() => { const n = window.__cy.nodes('[?seed]').first(); const p = n.renderedPosition();
                     const r = document.getElementById('graph').getBoundingClientRect();
                     return {x: r.left + p.x, y: r.top + p.y}; }"""
        )
        page.mouse.move(pos["x"], pos["y"], steps=12)
        page.mouse.click(pos["x"], pos["y"])
        page.wait_for_timeout(2200)
        scroll_to(page, "revoke", 3200)
        video = page.video
        ctx.close()
        browser.close()
        assert video is not None
        return Path(video.path())


def to_gif(video: Path, out: Path, width: int = 880, fps: int = 8) -> None:
    ffmpeg = os.environ.get("FFMPEG") or shutil.which("ffmpeg") or "ffmpeg"
    with tempfile.TemporaryDirectory() as td:
        palette = Path(td) / "palette.png"
        filters = f"fps={fps},scale={width}:-1:flags=lanczos"
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-loglevel",
                "error",
                "-i",
                str(video),
                "-vf",
                f"{filters},palettegen=max_colors=128:stats_mode=diff",
                str(palette),
            ],
            check=True,
        )
        subprocess.run(
            [
                ffmpeg,
                "-y",
                "-loglevel",
                "error",
                "-i",
                str(video),
                "-i",
                str(palette),
                "-lavfi",
                f"{filters}[x];[x][1:v]paletteuse=dither=bayer:bayer_scale=4:diff_mode=rectangle",
                str(out),
            ],
            check=True,
        )


def main() -> None:
    report = Path(sys.argv[1] if len(sys.argv) > 1 else "site/report.html").resolve()
    out = Path(sys.argv[2] if len(sys.argv) > 2 else "docs/assets/report.gif")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory() as td:
        video = record(report, Path(td))
        to_gif(video, out)
    print(f"wrote {out} ({out.stat().st_size / 1024 / 1024:.1f} MB)")


if __name__ == "__main__":
    main()
