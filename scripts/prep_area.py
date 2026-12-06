#!/usr/bin/env python3
"""Prepare one 1x1 degree study area for the ZK-EUDR evaluation.

Inputs (downloaded by the operator, never committed):
  --gfc     JRC GFC2020 V4 GeoTIFF tile(s) covering the area (forest = 1)
  --loss    Hansen GFC lossyear GeoTIFF tile(s) (loss year 21..24 = after the 2020 cut-off)
  --car     CAR AREA_IMOVEL shapefile(s) of the state

Outputs in --out (stay on the evaluation host):
  map.bin     header + F and L bitsets on the GFC 10 m grid, padded to whole tiles
  plots.jsonl one polygon per line in lattice units (D per cell); no registry codes, no attributes
  area.json   area metadata (origin, pitch, sizes, counts)

Lattice: cell (i, j) has column i from the west edge and row j from the north edge of the
area; a vertex at (lon, lat) maps to x = round((lon - lon0) / pitch * D), y = round((lat0 - lat) / pitch * D).
"""
import argparse, json, math, struct
import numpy as np
import rasterio
from rasterio.merge import merge
from rasterio.warp import reproject, Resampling
import geopandas as gpd
from shapely.geometry import box, Polygon, MultiPolygon

T = 256
D = 1024

def load_merged(paths, bounds):
    srcs = [rasterio.open(p) for p in paths]
    arr, tr = merge(srcs, bounds=bounds)
    crs = srcs[0].crs
    for s in srcs:
        s.close()
    return arr[0], tr, crs

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lon0", type=float, required=True, help="west edge, degrees")
    ap.add_argument("--lat0", type=float, required=True, help="north edge, degrees")
    ap.add_argument("--size", type=float, default=1.0)
    ap.add_argument("--gfc", nargs="+", required=True)
    ap.add_argument("--loss", nargs="+", required=True)
    ap.add_argument("--car", nargs="+", required=True)
    ap.add_argument("--ver", type=int, default=1)
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-vertices", type=int, default=4096)
    a = ap.parse_args()
    lon0, lat0, size = a.lon0, a.lat0, a.size
    bounds = (lon0, lat0 - size, lon0 + size, lat0)

    gfc, gtr, crs = load_merged(a.gfc, bounds)
    pitch = gtr.a
    assert abs(gtr.e + pitch) < 1e-12, "GFC grid must be square, north-up"
    H, W = gfc.shape
    ntx, nty = math.ceil(W / T), math.ceil(H / T)
    F = np.zeros((nty * T, ntx * T), dtype=np.uint8)
    F[:H, :W] = (gfc == 1)

    # Hansen loss (30 m) resampled to the GFC grid with nearest neighbour; loss after 2020
    loss, ltr, lcrs = load_merged(a.loss, bounds)
    Lg = np.zeros((H, W), dtype=np.uint8)
    reproject(source=loss, destination=Lg, src_transform=ltr, src_crs=lcrs,
              dst_transform=gtr, dst_crs=crs, resampling=Resampling.nearest)
    L = np.zeros_like(F)
    L[:H, :W] = (Lg >= 21)

    import os
    os.makedirs(a.out, exist_ok=True)
    with open(os.path.join(a.out, "map.bin"), "wb") as f:
        f.write(b"ZKMAP1\0\0")
        f.write(struct.pack("<iiiq", T, ntx, nty, a.ver))
        for layer in (F, L):
            f.write(np.packbits(layer.reshape(-1), bitorder="little").tobytes())

    # CAR polygons fully inside the area (one margin cell)
    x0 = gtr.c
    y0 = gtr.f
    inner = box(x0 + 2 * pitch, y0 - (H - 2) * pitch, x0 + (W - 2) * pitch, y0 - 2 * pitch)
    n_in = n_skip = 0
    with open(os.path.join(a.out, "plots.jsonl"), "w") as out:
        for path in a.car:
            gdf = gpd.read_file(path, bbox=inner.bounds)
            gdf = gdf.to_crs(crs)
            for geom in gdf.geometry:
                if geom is None or geom.is_empty:
                    continue
                parts = list(geom.geoms) if isinstance(geom, MultiPolygon) else [geom]
                for poly in parts:
                    if not inner.contains(poly):
                        n_skip += 1
                        continue
                    ring = list(poly.exterior.coords)[:-1]
                    pts = []
                    for lon, lat in ring:
                        x = round((lon - x0) / pitch * D)
                        y = round((y0 - lat) / pitch * D)
                        if not pts or pts[-1] != [x, y]:
                            pts.append([x, y])
                    if len(pts) > 1 and pts[0] == pts[-1]:
                        pts.pop()
                    if len(pts) < 3 or len(pts) > a.max_vertices:
                        n_skip += 1
                        continue
                    # shapely validity of the quantised ring (simple polygon)
                    if not Polygon(pts).is_valid:
                        n_skip += 1
                        continue
                    out.write(json.dumps({"v": pts, "ha": round(poly.area / pitch ** 2 * 0.01, 3)}) + "\n")
                    n_in += 1
    meta = dict(lon0=x0, lat0=y0, pitch=pitch, D=D, T=T, W=W, H=H, ntx=ntx, nty=nty,
                forest_cells=int(F.sum()), loss_cells=int((F & L).sum()), plots=n_in, skipped=n_skip,
                note="ha is an approximation from cell area at 10 m; holes of CAR polygons are ignored")
    with open(os.path.join(a.out, "area.json"), "w") as f:
        json.dump(meta, f, indent=1)
    print(json.dumps(meta))

if __name__ == "__main__":
    main()
