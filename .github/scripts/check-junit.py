#!/usr/bin/env python3
"""Fails a run whose nextest JUnit file holds no test, or shows a skipped, failed or errored one.

    check-junit.py <junit.xml>

The `ci` profile's `junit.report-skipped = "ignored"` makes an ignored test a skipped one here. An empty file and
failed tests are read here, not left to nextest's exit status (`--no-tests=fail`, a failed test), because the Windows
elevation lane relays that status through `Start-Process -Credential`, which is not measured to relay it.
"""

import argparse
import sys
import xml.etree.ElementTree as ElementTree


def check(path):
    cases = ElementTree.parse(path).getroot().findall(".//testcase")
    skipped = [case for case in cases if case.find("skipped") is not None]
    failed = [case for case in cases if case.find("failure") is not None or case.find("error") is not None]
    problems = []
    if not cases:
        problems.append("0 tests ran")
    if skipped:
        problems.append(f"{len(skipped)} skipped: {[case.get('name') for case in skipped]}")
    if failed:
        problems.append(f"{len(failed)} failed: {[case.get('name') for case in failed]}")
    return problems


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("junit")
    args = parser.parse_args(argv)
    problems = check(args.junit)
    for problem in problems:
        print(f"::error::{args.junit}: {problem}")
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
