"""Check that the public CSV covers every scenario run by the four suites."""
import argparse
from collections import Counter
import csv
from pathlib import Path
import re


def verify(catalog, suites):
    with catalog.open(encoding="utf-8-sig", newline="") as source:
        reader = csv.DictReader(source, strict=True)
        if not {"id", "command"}.issubset(reader.fieldnames or ()):
            raise SystemExit("Catalog needs id and command columns.")
        expected = [(row["command"], row["id"]) for row in reader]
    observed = [(command, case_id) for command, ids in suites.items() for case_id in ids]
    failed = False
    for label, entries in (("Catalog", expected), ("Suites", observed)):
        duplicates = sorted(case_id for case_id, n in Counter(case_id for _, case_id in entries).items() if n > 1)
        if duplicates:
            print(f"{label} contains duplicate IDs: {', '.join(duplicates)}")
            failed = True
    for label, difference in (("Missing from CSV", set(observed) - set(expected)),
                              ("Extra in CSV", set(expected) - set(observed))):
        if difference:
            print(f"{label}: {sorted(difference)}")
            failed = True
    if failed:
        raise SystemExit(1)
    for command, ids in suites.items():
        print(f"{command}: {len(ids)} IDs match")
    print(f"{len(observed)} unique scenario IDs match the catalog.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path, help="Fresh core conformance report")
    parser.add_argument("session", type=Path, help="Output from conformance or the session suite")
    parser.add_argument("approvals", type=Path)
    parser.add_argument("subjects", type=Path)
    args = parser.parse_args()

    report = args.report.read_text(encoding="utf-8")
    suites = {"npm run test:conformance": re.findall(r"^\| (S-[A-Z0-9-]+) \| green \|", report, re.M)}
    for command, prefix, path in (
        ("test:session-rules", "SES", args.session),
        ("test:approvals", "APR", args.approvals),
        ("test:subject-rules", "SUB", args.subjects),
    ):
        suites[f"npm run {command}"] = re.findall(
            rf"^(S-{prefix}-[0-9]+) PASS(?: .+)?$", path.read_text(encoding="utf-8"), re.M
        )
    if not all(suites.values()):
        raise SystemExit("Each suite must report at least one passing scenario ID.")
    verify(Path(__file__).with_name("TEST-CASES.csv"), suites)


if __name__ == "__main__":
    main()
