#!/usr/bin/env python3
"""Regenerates docs/ALERTS.md (from the Prometheus rule files) and docs/METRICS.md (from a live scrape).
usage: python3 observability/tools/gen_docs.py [--signer http://localhost:8484/metrics] [--probe http://localhost:9101/metrics]
The alert catalogue needs no running services; the metric catalogue needs signerd + sigprobe running."""
import glob, re, sys, urllib.request, yaml, os, argparse, collections
root = os.path.join(os.path.dirname(__file__), "..", "..")
ap = argparse.ArgumentParser(); ap.add_argument("--signer"); ap.add_argument("--probe"); a = ap.parse_args()

# ───────── alerts ─────────
rows = []
for f in sorted(glob.glob(f"{root}/observability/prometheus/rules/*-alerts.yml")):
    for g in yaml.safe_load(open(f))["groups"]:
        for r in g["rules"]:
            if "alert" not in r: continue
            l, an = r.get("labels", {}), r.get("annotations", {})
            rows.append((g["name"], r["alert"], l.get("severity", ""), l.get("area", ""), l.get("control", ""), " ".join(str(r["expr"]).split()), r.get("for", "0m"),
                         an.get("summary", ""), an.get("description", "")))
sev = {"critical": 0, "warning": 1, "info": 2, "none": 3}
out = ["# Alert catalogue", "", "*Generated from `observability/prometheus/rules/*-alerts.yml` by `observability/tools/gen_docs.py` — do not edit by hand.*", "",
       f"{len(rows)} alerts. **critical** = page now · **warning** = look today · **info** = awareness. `control` = the kind of assurance the alert supports.", ""]
by = collections.OrderedDict()
for r in rows: by.setdefault(r[0], []).append(r)
for grp, rs in by.items():
    out += [f"## {grp}", "", "| Alert | Severity | Area / control | Fires when | For | Meaning / what to do |", "|---|---|---|---|---|---|"]
    for _, n, s, ar, c, e, fo, su, de in sorted(rs, key=lambda x: (sev.get(x[2], 9), x[1])):
        expr = e.replace("|", "\\|")
        out.append(f"| `{n}` | **{s}** | {ar} / {c} | `{expr}` | {fo} | {su}.{(' ' + de) if de else ''} |")
    out.append("")
open(f"{root}/docs/ALERTS.md", "w").write("\n".join(out))
print("docs/ALERTS.md:", len(rows), "alerts")

# ───────── metrics ─────────
def scrape(url):
    return urllib.request.urlopen(url, timeout=5).read().decode()
if a.signer:
    helps, types, labels = {}, {}, collections.defaultdict(set)
    for url in [a.signer] + ([a.probe] if a.probe else []):
        for line in scrape(url).splitlines():
            if line.startswith("# HELP "):
                _, _, n, *h = line.split(" "); helps[n] = " ".join(h)
            elif line.startswith("# TYPE "):
                _, _, n, t = line.split(" "); types[n] = t
            elif line and not line.startswith("#"):
                m = re.match(r"^([a-zA-Z_:][a-zA-Z0-9_:]*)(\{([^}]*)\})?", line)
                if m and m.group(3):
                    for k in re.findall(r'([a-zA-Z_][a-zA-Z0-9_]*)="', m.group(3)):
                        if k != "le": labels[m.group(1)].add(k)
    keep = [n for n in sorted(helps) if n.startswith(("signer_", "probe_"))]
    out = ["# Metric catalogue", "", "*Generated from a live scrape of `signerd` (`/metrics` on :9100, host :8484) and `sigprobe` (:9101) by `observability/tools/gen_docs.py` — do not edit by hand.*", "",
           f"{len(keep)} application metrics (plus the standard Go runtime and process metrics, `go_*` / `process_*`). "
           "Types: **counter** only goes up (use `rate()`/`increase()`); **gauge** is a current value; **histogram** has `_bucket/_sum/_count`.", "",
           "| Metric | Type | Labels | What it measures |", "|---|---|---|---|"]
    for n in keep:
        base = n[:-len("_total")] if False else n
        lab = ", ".join(sorted(labels.get(n, set()) | labels.get(n + "_bucket", set()))) or "—"
        out.append(f"| `{n}` | {types.get(n, '?')} | {lab} | {helps[n]} |")
    open(f"{root}/docs/METRICS.md", "w").write("\n".join(out) + "\n")
    print("docs/METRICS.md:", len(keep), "metrics")
