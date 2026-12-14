#!/usr/bin/env python3
"""Genera tools/data/android_c2.tsv.gz (familia<TAB>dominio) a partir de Maltrail Trails.

Se usa EXCLUSIVAMENTE la revisión e7d704c8 de stamparm/trails, la última publicada bajo licencia MIT
(«Pre-Existing MIT Material», sección 8 de su licencia actual). Lo publicado después tiene una licencia
que no permite redistribuirlo y NO se usa. Copyright (c) 2014-2026 Maltrail developers.
Uso: prep_trails.py <carpeta con el tar extraído> [tranco_top.csv]
"""
import sys, os, re, gzip, glob
BASE = "e7d704c8c18f31eed28645cccb40fc53705f94be"
src = sys.argv[1]
top = set()
if len(sys.argv) > 2:
    for i, line in enumerate(open(sys.argv[2])):
        if i >= 30000: break
        top.add(line.strip().split(",")[-1].lower())
DOM = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)*\.[a-z][a-z0-9-]{1,23}$")
out, drop = [], 0
for f in sorted(glob.glob(os.path.join(src, "*", "android_*.txt"))):
    fam = os.path.basename(f)[len("android_"):-4]
    seen = set()
    for line in open(f, encoding="utf-8", errors="replace"):
        d = line.split("#")[0].strip().lower().rstrip(".")
        if not d or "/" in d or ":" in d or not DOM.match(d) or len(d) > 120: continue
        if d in top or d.count(".") == 0: drop += 1; continue
        if d not in seen: seen.add(d); out.append((fam, d))
with gzip.open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "android_c2.tsv.gz"), "wt", compresslevel=9) as g:
    g.write(f"# Maltrail Trails @ {BASE} (MIT). Copyright (c) 2014-2026 Maltrail developers (https://github.com/stamparm/trails)\n")
    for fam, d in out: g.write(f"{fam}\t{d}\n")
print(len(out), "dominios,", len({f for f, _ in out}), "familias,", drop, "descartados por populares")
