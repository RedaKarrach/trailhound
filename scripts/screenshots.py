"""Capture real screenshots of a generated report with headless Chromium (Playwright).

    trailhound demo site/
    python scripts/screenshots.py site/report.html docs/assets

Needs `pip install playwright` (the `docs` extra) and `playwright install chromium`.
"""

from __future__ import annotations

import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

SHOTS = [
    # (file name, section id or None for the top, theme, viewport height)
    ("report-overview.png", None, "dark", 900),
    ("report-timeline.png", "timeline-sec", "dark", 760),
    ("report-attack-path.png", "graph-sec", "dark", 860),
    ("report-findings.png", "findings", "dark", 900),
    ("report-light.png", "scope", "light", 900),
]


def main() -> None:
    report = Path(sys.argv[1] if len(sys.argv) > 1 else "site/report.html").resolve()
    out = Path(sys.argv[2] if len(sys.argv) > 2 else "docs/assets")
    out.mkdir(parents=True, exist_ok=True)
    with sync_playwright() as p:
        browser = p.chromium.launch()
        for name, section, theme, height in SHOTS:
            page = browser.new_page(viewport={"width": 1440, "height": height}, device_scale_factor=1,
                                    color_scheme=theme)  # type: ignore[arg-type]
            page.goto(report.as_uri(), wait_until="networkidle")
            page.wait_for_function("window.cytoscape !== undefined && window.vis !== undefined")
            page.wait_for_timeout(1200)
            if section:
                page.evaluate(f"document.getElementById('{section}').scrollIntoView()")
                page.wait_for_timeout(400)
            page.screenshot(path=str(out / name))
            print("wrote", out / name)
            page.close()
        browser.close()


if __name__ == "__main__":
    main()
