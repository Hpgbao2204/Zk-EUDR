#!/usr/bin/env python3
"""Compare the CellCover witness generator with GDAL's rasteriser.

For every plot of a prepared area, rasterise the lattice polygon with
rasterio.features.rasterize(all_touched=True) (GDAL) on the cells of its
bounding box and compare the burned cells with the cover written by
`go run ./cmd/rq1check -runs RUNS`. Each cell on which the two disagree is
classified with shapely as
  interior: the cell and the polygon share positive area,
  touch:    they meet only on the boundary (an edge or a corner of the cell),
  none:     they do not meet.
Only aggregate counts are written; polygons and runs stay on the host.

usage: rq1_gdal.py AREA_DIR RUNS.jsonl NAME OUT.jsonl
"""
import json, os, sys, time
import numpy as np
from affine import Affine
from rasterio.features import rasterize
from shapely.geometry import Polygon, box

D = 1024

def main():
    area, runs_path, name, out = sys.argv[1:5]
    agg = dict(area=name, plots=0, identical=0, cells_ours=0, cells_gdal=0,
               only_ours=dict(interior=0, touch=0, none=0), only_gdal=dict(interior=0, touch=0, none=0),
               plots_only_touch=0, plots_interior_diff=0)
    t0 = time.time()
    with open(os.path.join(area, "plots.jsonl")) as fp, open(runs_path) as fr:
        for lp, lr in zip(fp, fr):
            v = json.loads(lp)["v"]
            runs = json.loads(lr)["runs"] or []
            poly = Polygon(v)
            ours = set()
            for j, lo, hi in runs:
                ours.update((i, j) for i in range(lo, hi + 1))
            xs = [p[0] for p in v]; ys = [p[1] for p in v]
            i0, i1 = min(xs) // D - 1, max(xs) // D + 1
            j0, j1 = min(ys) // D - 1, max(ys) // D + 1
            w, h = i1 - i0 + 1, j1 - j0 + 1
            # flip y so that the transform is north-up: pixel row r is lattice row j0 + r
            geom = Polygon([(x, -y) for x, y in v])
            tr = Affine(D, 0, i0 * D, 0, -D, -j0 * D)
            arr = rasterize([(geom, 1)], out_shape=(h, w), transform=tr, all_touched=True, fill=0, dtype="uint8")
            rr, cc = np.nonzero(arr)
            gdal = set(zip((cc + i0).tolist(), (rr + j0).tolist()))
            agg["plots"] += 1
            agg["cells_ours"] += len(ours)
            agg["cells_gdal"] += len(gdal)
            if ours == gdal:
                agg["identical"] += 1
                continue
            kinds = []
            for side, cells in (("only_ours", ours - gdal), ("only_gdal", gdal - ours)):
                for i, j in cells:
                    c = box(i * D, j * D, (i + 1) * D, (j + 1) * D)
                    if c.intersection(poly).area > 0:
                        k = "interior"
                    elif c.intersects(poly):
                        k = "touch"
                    else:
                        k = "none"
                    agg[side][k] += 1
                    kinds.append(k)
            if any(k != "touch" for k in kinds):
                agg["plots_interior_diff"] += 1
            else:
                agg["plots_only_touch"] += 1
    agg["seconds"] = round(time.time() - t0, 1)
    print(json.dumps(agg))
    with open(out, "a") as f:
        f.write(json.dumps(agg) + "\n")

if __name__ == "__main__":
    main()
