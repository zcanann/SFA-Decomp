#!/usr/bin/env python3
"""Count immediate r3 comparisons following direct calls to mainGetBit.

Only classify the very next instruction. A later comparison may concern a
narrowed value, a saved temporary or a different call. The preceding li is
a clue to the bit ID, not a control-flow analysis of the argument.
"""
from __future__ import annotations

import argparse
from collections import Counter, defaultdict
import csv
from pathlib import Path
import struct
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from orig.call_symbol_audit import call_destination
from orig.sda_symbol_audit import load_version
from version_progress import CODE_SECTIONS


def classify(window):
    """Decode cmpwi or cmplwi and an optional branch on the same EQ bit."""
    if len(window) < 4:
        return "other", None, None
    insn = int.from_bytes(window[:4], "big")
    # Ignore the destination CR field and require a word comparison with r3.
    opcode = (insn >> 16) & 0xFC7F
    compare = {0x2803: "cmplwi", 0x2C03: "cmpwi"}.get(opcode)
    if compare is None:
        return "other", None, None
    immediate = int.from_bytes(window[2:4], "big", signed=compare == "cmpwi")
    branch = None
    if len(window) >= 8:
        bc = int.from_bytes(window[4:8], "big")
        eq_bit = ((insn >> 23) & 7) * 4 + 2
        if bc >> 26 == 16 and (bc >> 16) & 31 == eq_bit:
            branch = {12: "beq", 4: "bne"}.get((bc >> 21) & 30)
    return compare, immediate, branch


def comparisons(version):
    dol, functions, _, splits = load_version(version)
    target, = (f.address for f in functions if f.name == "mainGetBit")
    code = [span for span in splits if span.section in CODE_SECTIONS]
    for section in dol.text_sections:
        data = dol.data[section.offset:section.offset + section.size]
        for offset in range(0, len(data), 4):
            address = section.address + offset
            word, = struct.unpack_from(">I", data, offset)
            if call_destination(word, address) != target:
                continue
            function = next((f.name for f in functions if f.contains(address)), None)
            unit = next((s.unit for s in code if s.start <= address < s.end), None)
            window = data[offset + 4:offset + 12]
            compare, immediate, branch = classify(window)
            bit = None
            if offset >= 4 and data[offset - 4:offset - 2] == b"\x38\x60":
                bit = hex(int.from_bytes(data[offset - 2:offset], "big"))
            yield {
                "call": hex(address), "unit": unit, "function": function, "preceding_li_r3": bit,
                "compare": compare, "immediate": immediate, "branch": branch, "following_bytes": window.hex(),
            }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", nargs="?", default="GSAE01")
    parser.add_argument("--csv", type=Path, help="Write one row per direct call")
    args = parser.parse_args()
    rows = list(comparisons(args.version))
    if not rows:
        parser.error(f"No direct calls to mainGetBit in {args.version}")
    if args.csv:
        with args.csv.open("w", newline="") as out:
            writer = csv.DictWriter(out, fieldnames=rows[0].keys())
            writer.writeheader()
            writer.writerows(rows)

    units = defaultdict(set)
    signed = Counter()
    for row in rows:
        if row["unit"]:
            units[row["unit"]].add(row["compare"])
        if row["compare"] == "cmpwi":
            signed[row["function"], row["immediate"], row["branch"]] += 1
    print(args.version, len(rows), "calls", dict(Counter(r["compare"] for r in rows)))
    groups = Counter(" + ".join(sorted(kinds - {"other"})) or "neither" for kinds in units.values())
    print(len(units), "mapped units", dict(groups))
    for (function, immediate, branch), count in signed.items():
        print(f"{count:3}  {function}  cmpwi r3, {immediate}  {branch or ''}")


if __name__ == "__main__":
    main()
