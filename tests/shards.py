"""Running the suite in parts, on several machines, without losing a test on the way.

    pytest -n 6 --shard 2/4 --seen seen/2.json     the second of four parts, and a note of what became of each test
    python tests/shards.py seen/*.json             that the parts together are the whole suite

A part that never ran, a test in no part, and a test that skipped itself where it should not have all look like success
to pytest. The second command fails on each of them.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

# Tests that may skip themselves on GitHub's machines, and why. Any other skip there is a mistake in the setup.
MAY_SKIP = {
    "tests/test_service_environment.py::test_the_service_account_ignores_HOME_from_its_caller": "needs root, which these jobs are not",
    "tests/test_updates.py::test_a_tree_from_the_build_account_keeps_no_hidden_permission": "needs macOS; mac-updates.yml runs it",
}


def pytest_addoption(parser):
    group = parser.getgroup("shards")
    group.addoption("--shard", metavar="I/N", help="run only part I of N (from 1)")
    group.addoption("--seen", metavar="FILE", help="write down every test of the suite, and what became of those that ran")


def part_of(option: str) -> tuple[int, int]:
    i, n = (int(x) for x in option.split("/"))
    assert 1 <= i <= n, f"--shard {option}"
    return i - 1, n


def pytest_configure(config):
    config.pluginmanager.register(seen := Seen(config), "shards-seen")
    if config.pluginmanager.hasplugin("xdist"):  # what defines the hook that FromWorkers has
        config.pluginmanager.register(FromWorkers(seen), "shards-from-workers")


class Seen:
    def __init__(self, config):
        self.config, self.file, self.all, self.ran = config, config.getoption("--seen"), [], {}
        self.worker = getattr(config, "workerinput", None)

    def pytest_collection_modifyitems(self, config, items):
        self.all = [item.nodeid for item in items]
        if option := config.getoption("--shard"):
            i, n = part_of(option)
            # Every n-th, so that the slow files, whose tests are alike, are shared out evenly.
            config.hook.pytest_deselected(items=[item for k, item in enumerate(items) if k % n != i])
            items[:] = items[i::n]

    def pytest_sessionfinish(self, session):
        if self.worker is not None:
            self.config.workeroutput["shards_all"] = self.all
        elif self.file:
            Path(self.file).parent.mkdir(parents=True, exist_ok=True)
            Path(self.file).write_text(json.dumps({"all": self.all, "ran": self.ran}, indent=1))

    def pytest_runtest_logreport(self, report):
        if self.worker is not None:
            return
        if report.when == "call" or report.outcome != "passed":  # a skip or a broken fixture has no call
            why = report.longrepr[2] if report.skipped and isinstance(report.longrepr, tuple) else ""
            expected = hasattr(report, "wasxfail")
            self.ran.setdefault(report.nodeid, []).append(["xfailed" if expected else report.outcome, why])


class FromWorkers:
    """With pytest-xdist the tests are collected in its workers only."""

    def __init__(self, seen: Seen):
        self.seen = seen

    def pytest_testnodedown(self, node, error):
        self.seen.all = self.seen.all or getattr(node, "workeroutput", {}).get("shards_all", [])


def trouble(parts: list[dict]) -> list[str]:
    """What is wrong with these parts as one run of the suite."""
    if not parts:
        return ["no part has reported"]
    found = []
    every = parts[0]["all"]
    if not every or any(p["all"] != every for p in parts):
        found.append("the parts did not start from the same list of tests")
    ran: dict[str, list] = {}
    for p in parts:
        for test, ends in p["ran"].items():
            if test in ran:
                found.append(f"ran in two parts: {test}")
            ran[test] = ends
    found += [f"never ran: {test}" for test in every if test not in ran]
    for test, ends in ran.items():
        for outcome, why in ends:
            if outcome == "skipped" and test not in MAY_SKIP:
                found.append(f"skipped: {test} ({why})")
            if outcome == "failed":
                found.append(f"failed: {test}")
    return found


if __name__ == "__main__":
    reports = [json.loads(Path(p).read_text()) for p in sys.argv[1:]]
    wrong = trouble(reports)
    print("\n".join(wrong) or f"All {len(reports[0]['all'])} tests ran, in {len(reports)} parts.")
    sys.exit(bool(wrong))
