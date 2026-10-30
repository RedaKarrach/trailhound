"""Parse every ```mermaid block in the Markdown docs with the real Mermaid parser.

    python scripts/validate_mermaid.py README.md docs/*.md

Loads mermaid@11 in headless Chromium (Playwright) and calls mermaid.parse() on each
block; exits non-zero on the first syntax error.
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

from playwright.sync_api import sync_playwright

BLOCK = re.compile(r"```mermaid\n(.*?)```", re.S)
PAGE = """<!doctype html><html><body>
<script src="https://cdn.jsdelivr.net/npm/mermaid@11.4.1/dist/mermaid.min.js"></script>
</body></html>"""


def main() -> int:
    blocks = [(p, b) for p in map(Path, sys.argv[1:]) for b in BLOCK.findall(p.read_text(encoding="utf-8"))]
    if not blocks:
        print("no mermaid blocks found")
        return 1
    failed = 0
    with sync_playwright() as pw:
        browser = pw.chromium.launch()
        page = browser.new_page()
        page.set_content(PAGE, wait_until="networkidle")
        page.wait_for_function("window.mermaid !== undefined")
        for path, text in blocks:
            result = page.evaluate(
                f"""async () => {{
                    try {{
                        await mermaid.parse({json.dumps(text)});
                        const id = 'm' + Math.random().toString(36).slice(2);
                        const {{svg}} = await mermaid.render(id, {json.dumps(text)});
                        return 'ok ' + svg.length;
                    }} catch (e) {{ return 'error ' + (e.message || e); }}
                }}"""
            )
            print(f"{path}: {result[:120]}")
            failed += result.startswith("error")
        browser.close()
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
