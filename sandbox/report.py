"""Turn the run's junit.xml and world.json into report.md: what passed, what failed and why, and the numbers."""

from __future__ import annotations

import json
import sys
import xml.etree.ElementTree as ET
from pathlib import Path


def main(out: Path) -> None:
    junit = out / "junit.xml"
    if not junit.exists():
        return
    rows, failed = [], []
    for case in ET.parse(junit).getroot().iter("testcase"):
        name = f"{case.get('classname', '').split('.')[-1]}::{case.get('name')}"
        problem = case.find("failure") if case.find("failure") is not None else case.find("error")
        if problem is not None:
            first = (problem.get("message") or problem.text or "").strip().splitlines()
            failed.append((name, first[0][:300] if first else ""))
            rows.append(f"| FAIL | `{name}` | {case.get('time')} s |")
        elif case.find("skipped") is not None:
            rows.append(f"| skip | `{name}` | |")
        else:
            rows.append(f"| ok | `{name}` | {case.get('time')} s |")
    lines = ["# agent-auth sandbox run", "", f"{len(rows) - len(failed)} of {len(rows)} scenarios passed.", ""]
    if failed:
        lines += ["## Failures", ""] + [f"- `{n}`: {why}" for n, why in failed] + [""]
    world = out / "world.json"
    if world.exists():
        notes = json.loads(world.read_text()).get("notes", {})
        lines += ["## Measurements", ""] + [f"- {k}: {v}" for k, v in notes.items() if not str(v).startswith("<")] + [""]
    lines += ["## Scenarios", "", "| | scenario | time |", "|---|---|---|", *rows, ""]
    (out / "report.md").write_text("\n".join(lines))
    print("\n".join(lines[:4 + len(failed) + 3]))


if __name__ == "__main__":
    main(Path(sys.argv[1]))
