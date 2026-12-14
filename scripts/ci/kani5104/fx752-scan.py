#!/usr/bin/env python3
# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Scan `cbmc --show-points-to-sets --json-ui` output for the shape of issue 5104.

usage: fx752-scan.py CASE POINTS_TO_FILE OUT_TSV

The output has one JSON object per dereference, each key on its own line:
"Pointer", "PointsToSet", "PointsToSetSize", "RetainedValuesSet", "RetainedValuesSetSize", "Value".
The file is read line by line, so its size does not matter.

A dereference is flagged when its points-to set has two or more `object_descriptor` entries
with the same root object and at least one of them has a constant offset other than 0. The root
of an object is the symbol up to its SSA suffix (`name!0@1` of `name!0@1[0][0]`), or the text
before the first `[` for objects without one. `same_object_select` says whether the value picks
between targets by `pointer_object(...) = pointer_object(...)`.

OUT_TSV gets one line per flagged dereference: case, line of "Pointer" in POINTS_TO_FILE,
pointer, points-to set size, roots with several entries, same_object_select, the descriptors,
and the value. Printed on stdout: case, dereferences read, largest points-to set, dereferences
with two or more entries, flagged dereferences.
"""

import json
import re
import sys

SSA_ROOT = re.compile(r"^(.*?![0-9]+(?:@[0-9]+)?)")
SAME_OBJECT_SELECT = re.compile(r"pointer_object\(.*\) = pointer_object\(")


def field(line):
    """The value of a `"key": value` line of the JSON output."""
    text = line.strip().rstrip(",")
    return json.loads("{" + text + "}").popitem()[1]


def descriptor(text):
    """(object, offset) of `object_descriptor(OBJECT, OFFSET)`, or None for other entries."""
    prefix = "object_descriptor("
    if not (text.startswith(prefix) and text.endswith(")")):
        return None
    obj, _, offset = text[len(prefix):-1].rpartition(", ")
    return obj, offset


def root(obj):
    match = SSA_ROOT.match(obj)
    return match.group(1) if match else obj.split("[", 1)[0]


def assess(entry):
    """The roots with several entries, at least one at a constant offset other than 0."""
    groups = {}
    for text in entry.get("PointsToSet", []):
        parsed = descriptor(text)
        if parsed is not None:
            groups.setdefault(root(parsed[0]), []).append(parsed[1])
    flagged = []
    for name, offsets in groups.items():
        if len(offsets) >= 2 and any(o.lstrip("-").isdigit() and int(o) != 0 for o in offsets):
            flagged.append(name)
    return flagged


def main():
    case, path, out_path = sys.argv[1:4]
    count = largest = several = flagged_count = 0
    entry = {}
    with open(path, encoding="utf-8", errors="replace") as src, \
            open(out_path, "a", encoding="utf-8") as out:

        def finish():
            nonlocal count, largest, several, flagged_count
            if "Pointer" not in entry:
                return
            count += 1
            size = len(entry.get("PointsToSet", []))
            largest = max(largest, size)
            if size >= 2:
                several += 1
            roots = assess(entry)
            if roots:
                flagged_count += 1
                value = entry.get("Value", "")
                select = "yes" if SAME_OBJECT_SELECT.search(value) else "no"
                row = [case, str(entry["line"]), entry["Pointer"], str(size), " ".join(roots),
                       select, " | ".join(entry.get("PointsToSet", [])), value]
                out.write("\t".join(x.replace("\t", " ") for x in row) + "\n")

        for number, line in enumerate(src, 1):
            key = line.strip().split(":", 1)[0]
            if key == '"Pointer"':
                finish()
                entry = {"line": number, "Pointer": field(line)}
            elif entry and key in ('"PointsToSet"', '"Value"'):
                entry[key.strip('"')] = field(line)
            elif entry and line.strip() in ("}", "},"):
                finish()
                entry = {}
        finish()
    print(f"{case}\t{count}\t{largest}\t{several}\t{flagged_count}")


if __name__ == "__main__":
    main()
