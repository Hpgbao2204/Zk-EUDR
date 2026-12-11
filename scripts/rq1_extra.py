#!/usr/bin/env python3
"""Aggregates for the RQ1 review items (no polygons leave the host).

Writes results/rq1_extra.json with
  meta:      per study area, the window (west/north edge, pitch, size), CRS, the
             SHA-256 of the prepared map and plot files, the raw input files with
             their SHA-256, and the preparation rules;
  confusion: per area, policy (strict: k > 0, loss: kL > 0) and baseline
             (vertex, centroid, bbox) the counts TP, FP, FN, TN against the exact
             cover, where a positive is a flagged plot;
  check:     the lines written by cmd/rq1check and scripts/rq1_gdal.py;
  percell:   per area, the lower bound a*cells*V + b*cells on an exact per-cell
             circuit (fit of cmd/percellsize, cells = cover cells <= window
             cells) against the Groth16 size of the CellCover class of the plot.
Hectares in the paper are sums over plots (CAR properties may overlap).

usage: scripts/rq1_extra.py [--raw ../data/raw] [--areas ../data/areas]
"""
import argparse, glob, hashlib, json, os
import pandas as pd

def sha(path, cache={}):
    if path not in cache:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(1 << 22), b""):
                h.update(b)
        cache[path] = h.hexdigest()
    return cache[path]

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--raw", default="../data/raw")
    ap.add_argument("--areas", default="../data/areas")
    ap.add_argument("--results", default="results")
    a = ap.parse_args()
    out = dict(meta={}, confusion={}, check=dict(rq1check=[], gdal=[]))
    raw = sorted(p for p in glob.glob(os.path.join(a.raw, "**", "*"), recursive=True)
                 if os.path.isfile(p) and p.lower().endswith((".tif", ".shp", ".dbf", ".shx", ".prj", ".zip")))
    out["raw_inputs"] = {os.path.relpath(p, a.raw): sha(p) for p in raw}
    for d in sorted(glob.glob(os.path.join(a.areas, "*", "area.json"))):
        name = os.path.basename(os.path.dirname(d))
        m = json.load(open(d))
        size = m.get("W", 0) * m.get("pitch", 0)
        out["meta"][name] = dict(
            west=m.get("lon0"), north=m.get("lat0"), size_deg=size, pitch_deg=m.get("pitch"),
            crs="EPSG:4326 (GFC2020 V4 grid)", D=m.get("D"), T=m.get("T"), plots=m.get("plots"), skipped=m.get("skipped"),
            map_sha256=sha(os.path.join(os.path.dirname(d), "map.bin")),
            plots_sha256=sha(os.path.join(os.path.dirname(d), "plots.jsonl")),
            rules="vertices snapped to the nearest lattice point (D=1024 per cell); multipolygon parts kept as separate plots; "
                  "holes ignored; plots not fully inside the window (one-cell margin), with <3 or >4096 vertices, "
                  "or invalid after snapping are skipped; GFC2020 forest = value 1, no-data = not forest; "
                  "Hansen lossyear >= 21 resampled to the GFC grid by nearest neighbour")
    for f in sorted(glob.glob(os.path.join(a.results, "rq1_*.csv"))):
        name = os.path.basename(f)[4:-4]
        if name in ("extra",) or not os.path.exists(os.path.join(a.areas, name)):
            continue
        d = pd.read_csv(f)
        res = {}
        for pol, col in (("strict", "k"), ("loss", "kL")):
            truth = d[col] > 0
            for base in ("vertex", "centroid", "bbox"):
                pred = d[f"{base}_{col}"] > 0
                res[f"{pol}/{base}"] = dict(TP=int((truth & pred).sum()), FP=int((~truth & pred).sum()),
                                            FN=int((truth & ~pred).sum()), TN=int((~truth & ~pred).sum()))
            res[f"{pol}/positives"] = int(truth.sum())
        res["plots"] = int(len(d))
        out["confusion"][name] = res
    # Groth16 R1CS of CellCover classes 0-4 on the study-area map (cmd/ccsize)
    cc = [215e3, 421e3, 893e3, 1.77e6, 3.88e6]
    pf = os.path.join(a.results, "percell.json")
    if os.path.exists(pf):
        fit = json.load(open(pf))["fit"]
        out["percell_fit"] = fit
        out["percell"] = {}
        for f in sorted(glob.glob(os.path.join(a.results, "rq1_*.csv"))):
            name = os.path.basename(f)[4:-4]
            if not os.path.exists(os.path.join(a.areas, name)):
                continue
            d = pd.read_csv(f)
            d = d[(d["class"] >= 0) & (d["class"] <= 4)]
            npc = fit["a_cell_edge"] * d["cells"] * d["v"] + fit["b_cell"] * d["cells"]
            ncc = d["class"].map(lambda c: cc[int(c)])
            r = npc / ncc
            out["percell"][name] = dict(plots=int(len(d)), ratio_median=float(r.median()), ratio_q1=float(r.quantile(.25)),
                                        ratio_q3=float(r.quantile(.75)), share_below_1=float((r < 1).mean()),
                                        npc_median=float(npc.median()), share_above_class4=float((npc > cc[4]).mean()))
    for key, fn in (("rq1check", "rq1_check.jsonl"), ("gdal", "rq1_gdal.jsonl")):
        p = os.path.join(a.results, fn)
        if os.path.exists(p):
            out["check"][key] = [json.loads(l) for l in open(p) if l.strip()]
    json.dump(out, open(os.path.join(a.results, "rq1_extra.json"), "w"), indent=1)
    print(json.dumps(out["confusion"], indent=1))
    print(json.dumps(out["check"], indent=1))
    print(json.dumps(out.get("percell"), indent=1))

if __name__ == "__main__":
    main()
