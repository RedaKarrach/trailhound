"""Download the public flaws.cloud CloudTrail dataset (Summit Route, 2020) for local use.

    python scripts/fetch_flaws.py --out data/flaws

~240 MB tar of gzipped CloudTrail files ({"Records": [...]}, 100k records per file),
anonymised by its publisher. It is real attack traffic against the deliberately
vulnerable flaws.cloud / flaws2.cloud CTF accounts. Source and background:
https://summitroute.com/blog/2020/10/09/public_dataset_of_cloudtrail_logs_from_flaws_cloud/

The data is never committed to this repository (data/ is in .gitignore). The tar is
extracted with the "data" filter, which refuses absolute paths, links outside the
target and device files.
"""

from __future__ import annotations

import argparse
import hashlib
import sys
import tarfile
import urllib.request
from pathlib import Path

URL = "https://summitroute.com/downloads/flaws_cloudtrail_logs.tar"


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, default=Path("data/flaws"))
    ap.add_argument("--keep-tar", action="store_true")
    args = ap.parse_args()
    args.out.mkdir(parents=True, exist_ok=True)
    tar_path = args.out / "flaws_cloudtrail_logs.tar"
    if not tar_path.exists():
        print(f"downloading {URL} (~240 MB) ...", file=sys.stderr)
        sha = hashlib.sha256()
        with urllib.request.urlopen(URL, timeout=60) as resp, tar_path.open("wb") as fh:  # noqa: S310
            while block := resp.read(1 << 20):
                sha.update(block)
                fh.write(block)
        print(f"sha256 {sha.hexdigest()}", file=sys.stderr)
    with tarfile.open(tar_path) as tar:
        tar.extractall(args.out, filter="data")
    if not args.keep_tar:
        tar_path.unlink()
    files = list(args.out.rglob("*.json.gz"))
    print(f"{len(files)} files in {args.out}. Next:")
    print(f"  trailhound ingest {args.out} --db flaws.duckdb")
    print("  trailhound detect --db flaws.duckdb")


if __name__ == "__main__":
    main()
