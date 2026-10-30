"""How many SigmaHQ AWS CloudTrail rules does TrailHound's translator accept?

    python scripts/sigma_coverage.py            # sparse-clones SigmaHQ/sigma into a temp dir
    python scripts/sigma_coverage.py --rules path/to/rules/cloud/aws/cloudtrail

Prints the translated/skipped counts and the reasons. The rules are read, not stored.
"""

from __future__ import annotations

import argparse
import subprocess
import tempfile
from collections import Counter
from pathlib import Path

from trailhound.detect.rules import load_sigma

REPO = "https://github.com/SigmaHQ/sigma.git"
SUBDIR = "rules/cloud/aws/cloudtrail"


def clone(dest: Path) -> tuple[Path, str]:
    subprocess.run(["git", "clone", "-q", "--depth", "1", "--filter=blob:none", "--sparse", REPO, str(dest)],
                   check=True)
    subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", SUBDIR], check=True)
    rev = subprocess.run(["git", "-C", str(dest), "rev-parse", "--short", "HEAD"], capture_output=True, text=True,
                         check=True).stdout.strip()
    return dest / SUBDIR, rev


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rules", type=Path)
    args = ap.parse_args()
    with tempfile.TemporaryDirectory() as td:
        if args.rules:
            path, rev = args.rules, "local"
        else:
            path, rev = clone(Path(td) / "sigma")
        rep = load_sigma([path])
        total = len(rep.loaded) + len(rep.skipped)
        print(f"SigmaHQ {rev}: {len(rep.loaded)}/{total} AWS CloudTrail rules translated")
        reasons = Counter(why.split(":")[0] for _, why in rep.skipped)
        for why, n in reasons.most_common():
            print(f"  {n:3d} skipped: {why}")
        for p, why in rep.skipped:
            print(f"      {Path(p).name}: {why}")


if __name__ == "__main__":
    main()
