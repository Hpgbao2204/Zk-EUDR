#!/usr/bin/env python3
"""Scale measured container times by per-core speed (psi).

A container limits cores and memory but runs on the laptop's faster cores.
psi = single-core score of the target board / single-core score of the host,
taken from public Geekbench 6 results (cite the result pages in the paper).
Scaled time = measured time / psi. This is an estimate, reported as such.

usage: psi.py RESULTS.csv HOST_SCORE D2=SCORE D3=SCORE D4=SCORE > scaled.csv
"""
import csv
import sys

src, host = sys.argv[1], float(sys.argv[2])
psi = {k: float(v) / host for k, v in (a.split("=") for a in sys.argv[3:])}
r = csv.DictReader(open(src))
w = csv.DictWriter(sys.stdout, fieldnames=r.fieldnames + ["psi", "ms_scaled"])
w.writeheader()
for row in r:
    p = psi.get(row["device"], 1.0)
    row["psi"] = f"{p:.3f}"
    try:
        row["ms_scaled"] = f"{float(row['ms']) / p:.1f}"
    except ValueError:
        row["ms_scaled"] = ""
    w.writerow(row)
