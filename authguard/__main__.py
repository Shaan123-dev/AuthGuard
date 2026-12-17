"""CLI: python -m authguard <policy.yaml> [--out reports]"""
import argparse
import json
import sys
from pathlib import Path

import httpx

from . import policy
from .engine import run


def main() -> int:
    ap = argparse.ArgumentParser(prog="authguard")
    ap.add_argument("policy")
    ap.add_argument("--out", default="reports")
    args = ap.parse_args()

    cfg, sha = policy.load(args.policy)
    with httpx.Client(base_url=cfg.target, follow_redirects=False, timeout=cfg.timeout_s) as client:
        report = run(cfg, client, sha)

    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    path = out / f"run-{report['run_id']}.json"
    path.write_text(json.dumps(report, indent=2), encoding="utf-8")

    for r in report["results"]:
        print(f"{r['verdict']:<22} {r['test_id']:<40} {' '.join(r['reasons'])}")
    print(f"\nsummary: {report['summary']}\nreport:  {path}")
    return 0 if set(report["summary"]) == {"pass"} else 1


if __name__ == "__main__":
    sys.exit(main())
