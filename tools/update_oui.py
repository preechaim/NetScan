#!/usr/bin/env python3
"""Rebuild core/data/oui.tsv from the IEEE registries.

    python tools/update_oui.py              # download from standards-oui.ieee.org
    python tools/update_oui.py --from DIR   # use oui.csv / mam.csv / oui36.csv in DIR

The IEEE server is slow (several minutes per file is normal). Only oui.csv,
the 24-bit registry, is required; the 28- and 36-bit registries refine it and
are skipped with a warning if they cannot be had.
"""

import argparse
import csv
import io
import os
import sys
import urllib.request

SOURCES = [
    ("oui.csv", "https://standards-oui.ieee.org/oui/oui.csv", True),
    ("mam.csv", "https://standards-oui.ieee.org/oui28/mam.csv", False),
    ("oui36.csv", "https://standards-oui.ieee.org/oui36/oui36.csv", False),
]
OUTPUT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                      "..", "core", "data", "oui.tsv")

# Not manufacturers: the first hides the assignee, the second is the parent
# block that the 28/36-bit registries subdivide.
SKIP = {"private", "ieee registration authority"}


def read_source(name, url, directory):
    if directory:
        with open(os.path.join(directory, name), "r", encoding="utf-8") as handle:
            return handle.read()
    print("Downloading %s ..." % url, file=sys.stderr)
    request = urllib.request.Request(url, headers={"User-Agent": "oui-updater"})
    with urllib.request.urlopen(request, timeout=1200) as response:
        return response.read().decode("utf-8")


def parse(text):
    rows = csv.reader(io.StringIO(text))
    header = next(rows)
    if header[:3] != ["Registry", "Assignment", "Organization Name"]:
        raise ValueError("unexpected header: %r" % header)
    for row in rows:
        if len(row) < 3:
            continue
        prefix = row[1].strip().upper()
        vendor = " ".join(row[2].split())
        if (len(prefix) in (6, 7, 9) and all(c in "0123456789ABCDEF" for c in prefix)
                and vendor and vendor.lower() not in SKIP):
            yield prefix, vendor


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    parser.add_argument("--from", dest="directory", help="read the CSVs from this directory")
    args = parser.parse_args()

    table = {}
    used = []
    for name, url, required in SOURCES:
        try:
            before = len(table)
            table.update(parse(read_source(name, url, args.directory)))
            used.append("%s (%d)" % (name, len(table) - before))
        except Exception as exc:
            if required:
                sys.exit("Failed to read %s: %s" % (name, exc))
            print("Skipping %s: %s" % (name, exc), file=sys.stderr)

    if len(table) < 30000:
        sys.exit("Only %d entries parsed; refusing to overwrite." % len(table))

    with open(OUTPUT, "w", encoding="utf-8", newline="\n") as handle:
        handle.write("# IEEE OUI registry, compacted by tools/update_oui.py\n")
        handle.write("# Sources: %s\n" % ", ".join(used))
        for prefix in sorted(table):
            handle.write("%s\t%s\n" % (prefix, table[prefix]))
    print("Wrote %d entries to %s" % (len(table), os.path.normpath(OUTPUT)))


if __name__ == "__main__":
    main()
