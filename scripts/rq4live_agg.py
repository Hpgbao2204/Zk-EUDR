#!/usr/bin/env python3
"""Commit-to-proof latency and backlog of an rq4live run.

For every record of the registration log: commit time = the listener's t_ms;
proof time = end of the epoch proof that covers it (results/rq4live_ops_rR.csv).
Writes results/rq4live_rR.json with latency quantiles, the share of committed
records proved by the end of the run, and the backlog (committed minus proved
records) sampled every 10 s. A settlement transaction on the local chain adds
one block on top of the proof time.

usage: rq4live_agg.py RESULTS_DIR RATE
"""
import bisect, json, os, sys
import pandas as pd

res, rate = sys.argv[1], sys.argv[2]
log = [json.loads(l) for l in open(os.path.join(res, f"rq4live_log_r{rate}.jsonl")) if l.strip()]
ck = [json.loads(l) for l in open(os.path.join(res, f"rq4live_ck_r{rate}.jsonl")) if l.strip()]
ops = pd.read_csv(os.path.join(res, f"rq4live_ops_r{rate}.csv"))
end_load = int(open(os.path.join(res, f"rq4live_end_r{rate}.txt")).read())
bounds = [c["n"] for c in ck]  # epoch e covers log positions [bounds[e-2], bounds[e-1])
done = {int(r.epoch): int(r.end_ms) for r in ops.itertuples() if int(r.ok) == 1}
lat, proved = [], []
for rec in log:
    e = bisect.bisect_right(bounds, rec["n"]) + 1  # first epoch whose bound exceeds n
    t = done.get(e)
    if t is not None:
        lat.append((t - rec["t_ms"]) / 1000)
        proved.append(t)
t0 = min(r["t_ms"] for r in log)
t_end = max([end_load] + proved)
commits = sorted(r["t_ms"] for r in log)
proved.sort()
series = []
for t in range(t0, t_end + 10_000, 10_000):
    c = bisect.bisect_right(commits, t)
    p = bisect.bisect_right(proved, t)
    series.append(dict(t_s=round((t - t0) / 1000), committed=c, proved=p, backlog=c - p))
s = pd.Series(lat)
q = lambda x: float(s.quantile(x)) if len(s) else None
out = dict(rate=float(rate), records=len(log), checkpointed=bounds[-1] if bounds else 0, proved=len(lat),
           epochs=len(ck), epochs_ok=len(done), load_s=round((end_load - t0) / 1000),
           drain_s=round((max(proved) - end_load) / 1000) if proved else None,
           proved_by_load_end=sum(1 for t in proved if t <= end_load),
           latency_s=dict(p50=q(.5), p95=q(.95), max=q(1.0), mean=float(s.mean()) if len(s) else None),
           ingest_rate=len(log) / max(1, (end_load - t0) / 1000),
           throughput=len(lat) / max(1, (max(proved) - t0) / 1000) if proved else None,
           series=series)
json.dump(out, open(os.path.join(res, f"rq4live_r{rate}.json"), "w"), indent=1)
print(json.dumps({k: v for k, v in out.items() if k != "series"}, indent=1))
