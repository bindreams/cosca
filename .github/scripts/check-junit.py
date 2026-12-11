#!/usr/bin/env python3
"""Fails a run whose nextest JUnit file shows a skipped, failed or errored test.

    check-junit.py <junit.xml>

The lane's `--no-tests=fail` owns a selection that matched nothing. The `ci` profile's
`junit.report-skipped = "ignored"` makes an ignored test a skipped one here. Failed tests are read here too because
the Windows elevation lane relays nextest's exit status through `Start-Process -Credential`, which is not measured to
relay it.
"""

import argparse
import sys
import xml.etree.ElementTree as ElementTree


def check(path):
    cases = ElementTree.parse(path).getroot().findall(".//testcase")
    skipped = [case for case in cases if case.find("skipped") is not None]
    failed = [case for case in cases if case.find("failure") is not None or case.find("error") is not None]
    problems = []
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
