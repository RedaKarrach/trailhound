# Regenerate the README's demo GIFs from real runs.
#   make demo        both GIFs (needs vhs, ttyd, ffmpeg and Playwright's Chromium)
#   make demo-site   the GitHub Pages demo into site/

PYTHON ?= python

.PHONY: demo demo-terminal demo-report demo-site test lint

demo: demo-terminal demo-report

demo-terminal:
	vhs docs/demo.tape

demo-report: demo-site
	$(PYTHON) scripts/report_gif.py site/report.html docs/assets/report.gif

demo-site:
	trailhound demo site

test:
	$(PYTHON) -m pytest --cov=trailhound

lint:
	ruff check . && ruff format --check . && mypy
