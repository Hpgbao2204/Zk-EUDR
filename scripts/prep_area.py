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

def pick_box(car_paths, raster_paths, size):
    """Whole-degree box (west edge, north edge) with the most CAR polygons whose
    centroid lies inside it, among boxes fully covered by every raster product."""
    gfc_b = [rasterio.open(p).bounds for p in raster_paths]
    def covered(lon0, lat0):
        # every corner of the box inside some GFC tile and some loss tile
        need = [(lon0 + dx, lat0 - dy) for dx in (0.001, size - 0.001) for dy in (0.001, size - 0.001)]
        gfc = [b for p, b in zip(raster_paths, gfc_b) if "GFC2020" in p]
        los = [b for p, b in zip(raster_paths, gfc_b) if "GFC2020" not in p]
        ok = lambda bs: all(any(b.left <= x <= b.right and b.bottom <= y <= b.top for b in bs) for x, y in need)
        return ok(gfc) and ok(los)
    counts = {}
    for p in car_paths:
        g = gpd.read_file(p)
        g = g.to_crs("EPSG:4326")
        c = g.geometry.representative_point()
        for x, y in zip(c.x, c.y):
            k = (math.floor(x), math.ceil(y))
            counts[k] = counts.get(k, 0) + 1
    for (lon0, lat0), n in sorted(counts.items(), key=lambda kv: -kv[1]):
        if covered(lon0, lat0):
            print(f"auto box has {n} CAR plots by centroid")
            return float(lon0), float(lat0)
    raise SystemExit("no whole-degree box with CAR plots is covered by the rasters")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--lon0", type=float, help="west edge, degrees")
    ap.add_argument("--lat0", type=float, help="north edge, degrees")
    ap.add_argument("--auto", action="store_true",
                    help="pick the whole-degree box with the most CAR plots that the GFC and loss tiles cover")
    ap.add_argument("--size", type=float, default=1.0)
    ap.add_argument("--gfc", nargs="+", required=True)
    ap.add_argument("--loss", nargs="+", required=True)
    ap.add_argument("--car", nargs="+", required=True)
    ap.add_argument("--ver", type=int, default=1)
    ap.add_argument("--ntiles", type=int, default=44,
                    help="crop or pad the map to ntiles x ntiles tiles (the shape the circuits are compiled for)")
    ap.add_argument("--out", required=True)
    ap.add_argument("--max-vertices", type=int, default=4096)
    a = ap.parse_args()
    a.size = float(a.size)
    if a.auto:
        a.lon0, a.lat0 = pick_box(a.car, a.gfc + a.loss, a.size)
        print(f"auto box: lon0={a.lon0} lat0={a.lat0}")
    lon0, lat0, size = a.lon0, a.lat0, a.size
    bounds = (lon0, lat0 - size, lon0 + size, lat0)

    gfc, gtr, crs = load_merged(a.gfc, bounds)
    pitch = gtr.a
    assert abs(gtr.e + pitch) < 1e-12, "GFC grid must be square, north-up"
    n = a.ntiles * T
    gfc = gfc[:n, :n]
    H, W = gfc.shape
    ntx = nty = a.ntiles
    F = np.zeros((nty * T, ntx * T), dtype=np.uint8)
    F[:H, :W] = (gfc == 1)

    # Hansen loss (30 m) resampled to the GFC grid with nearest neighbour; loss after 2020
    loss, ltr, lcrs = load_merged(a.loss, bounds)
    Lg = np.zeros((H, W), dtype=np.uint8)
    reproject(source=loss, destination=Lg, src_transform=ltr, src_crs=lcrs,
              dst_transform=gtr, dst_crs=crs, resampling=Resampling.nearest)
    L = np.zeros_like(F)
    L[:H, :W] = (Lg[:H, :W] >= 21)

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
