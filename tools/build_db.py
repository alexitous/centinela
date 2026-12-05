#!/usr/bin/env python3
"""Genera la base de datos de amenazas de Centinela.
Uso: build_db.py <dir_salida>
Fuentes (todas públicas, sin clave):
  - AssoEchap/stalkerware-indicators (paquetes, certificados, hashes y C2 de stalkerware)
  - phishing.army, hagezi TIF medium + fake, urlhaus-filter (dominios de phishing/malware)
  - assetlinks.json de cada marca en tools/brands.txt (certificados oficiales de apps conocidas)
"""
import sys, os, json, csv, io, re, struct, time, urllib.request, concurrent.futures as cf

OUT = sys.argv[1] if len(sys.argv) > 1 else "db"
HERE = os.path.dirname(os.path.abspath(__file__))
UA = {"User-Agent": "Mozilla/5.0 (Linux; Android 14) CentinelaDB/1.0"}
ECHAP = "https://raw.githubusercontent.com/AssoEchap/stalkerware-indicators/master/"
DOMAIN_LISTS = [
    "https://phishing.army/download/phishing_army_blocklist.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/tif.medium-onlydomains.txt",
    "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/fake-onlydomains.txt",
    "https://malware-filter.gitlab.io/malware-filter/urlhaus-filter-hosts.txt",
]
# apex de alojamientos compartidos / servicios enormes: nunca se bloquean enteros
NEVER = set("""google.com googleapis.com gstatic.com youtube.com github.com github.io githubusercontent.com microsoft.com live.com
office.com apple.com icloud.com amazonaws.com cloudfront.net blogspot.com vercel.app pages.dev web.app firebaseapp.com
netlify.app herokuapp.com weebly.com wixsite.com wordpress.com workers.dev azurewebsites.net windows.net r2.dev glitch.me
godaddysites.com webflow.io framer.app notion.site telegram.org t.me whatsapp.com facebook.com instagram.com twitter.com x.com
dropbox.com discord.com cloudflare.com akamaihd.net fastly.net bit.ly tinyurl.com duckdns.org ngrok.io ngrok-free.app
amazon.com amazon.es paypal.com wikipedia.org linkedin.com tiktok.com yahoo.com bing.com reddit.com""".split())
DOM_RE = re.compile(r"^[a-z0-9_-]+(\.[a-z0-9_-]+)+$")


def get(url, timeout=90, retries=2):
    for i in range(retries + 1):
        try:
            with urllib.request.urlopen(urllib.request.Request(url, headers=UA), timeout=timeout) as r:
                return r.read()
        except Exception as e:
            if i == retries:
                print("  ! fallo", url, e, file=sys.stderr)
                return None
            time.sleep(2)


def fnv64(s):
    h = 0xCBF29CE484222325
    for b in s.encode():
        h = ((h ^ b) * 0x100000001B3) & 0xFFFFFFFFFFFFFFFF
    return h - (1 << 64) if h >= (1 << 63) else h  # con signo, como Long de Kotlin


def yaml_entries(text):
    """Parser mínimo para el ioc.yaml de Echap (lista de mapas con listas simples y c2 anidado)."""
    out, cur, key, sub = [], None, None, None
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        if line.startswith("- name:"):
            cur = {"name": line.split(":", 1)[1].strip().strip("'\""), "c2": {}}
            out.append(cur); key = sub = None
        elif cur is None:
            continue
        elif re.match(r"^  [a-z0-9_]+:", line):
            k, v = line.strip().split(":", 1)
            key, sub = k, None
            if v.strip():
                cur[k] = v.strip().strip("'\"")
            elif k != "c2":
                cur[k] = []
        elif re.match(r"^    [a-z0-9_]+:", line) and key == "c2":
            sub = line.strip().rstrip(":")
            cur["c2"][sub] = []
        elif line.strip().startswith("- "):
            v = line.strip()[2:].strip().strip("'\"")
            if key == "c2" and sub:
                cur["c2"][sub].append(v)
            elif key and isinstance(cur.get(key), list):
                cur[key].append(v)
    return out


def build_ioc():
    apps, c2 = [], set()
    for f, kind in (("ioc.yaml", "stalkerware"), ("watchware.yaml", "watchware")):
        raw = get(ECHAP + f)
        if not raw:
            continue
        for e in yaml_entries(raw.decode("utf-8", "replace")):
            doms = [d.lower() for d in e["c2"].get("domains", []) if DOM_RE.match(d.lower())]
            apps.append({"n": e["name"], "t": e.get("type", kind), "p": e.get("packages", []) or [],
                         "c": [c.lower() for c in (e.get("certificates", []) or [])], "d": doms})
            if e.get("type", kind) == "stalkerware":
                c2.update(doms)
    hashes = {}
    raw = get(ECHAP + "samples.csv")
    if raw:
        for row in csv.DictReader(io.StringIO(raw.decode("utf-8", "replace"))):
            h = (row.get("SHA256") or "").strip().lower()
            if re.fullmatch(r"[0-9a-f]{64}", h):
                hashes[h] = "Stalkerware " + (row.get("App") or "").strip()
    return apps, c2, hashes


def build_domains(extra):
    doms = set(extra)
    for url in DOMAIN_LISTS:
        raw = get(url, timeout=180)
        n0 = len(doms)
        if raw:
            for line in raw.decode("utf-8", "replace").splitlines():
                line = line.strip().lower()
                if not line or line[0] in "#!":
                    continue
                d = line.split()[-1].lstrip("*.").rstrip(".")
                if DOM_RE.match(d) and d not in NEVER and len(d) < 200:
                    doms.add(d)
        print(f"  {url.split('/')[2]}: +{len(doms) - n0}")
    return doms


def reg_domain(host):
    p = host.split(".")
    if len(p) >= 3 and len(p[-1]) == 2 and p[-2] in ("co", "com", "org", "net", "gob", "gov", "edu", "ac"):
        return ".".join(p[-3:])
    return ".".join(p[-2:])


def fetch_assetlinks(host):
    raw = get(f"https://{host}/.well-known/assetlinks.json", timeout=12, retries=1)
    res = {}
    if not raw:
        return res
    try:
        for st in json.loads(raw.decode("utf-8", "replace")):
            t = st.get("target", {})
            if t.get("namespace") != "android_app" or not t.get("package_name"):
                continue
            fps = [f.replace(":", "").upper() for f in t.get("sha256_cert_fingerprints", [])]
            fps = [f for f in fps if re.fullmatch(r"[0-9A-F]{64}", f)]
            if fps:
                res.setdefault(t["package_name"], set()).update(fps)
    except Exception:
        pass
    return res


def build_brands():
    rows = []
    for line in open(os.path.join(HERE, "brands.txt"), encoding="utf-8"):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        parts = [p.strip() for p in line.split("|")]
        hosts = [h.strip() for h in parts[0].split(",") if h.strip()]
        name = parts[1] if len(parts) > 1 else hosts[0].split(".")[0].capitalize()
        aliases = [a.strip() for a in parts[2].split(";")] if len(parts) > 2 and parts[2] else []
        rows.append((hosts, name, aliases))
    allhosts = sorted({h for r in rows for h in r[0]})
    with cf.ThreadPoolExecutor(24) as ex:
        links = dict(zip(allhosts, ex.map(fetch_assetlinks, allhosts)))
    prev = {}
    try:
        for o in json.load(open(os.path.join(os.environ.get("PREV_DIR", ""), "brands.json"), encoding="utf-8")):
            prev[o["n"]] = o.get("p", {})
    except Exception:
        pass
    brands = []
    for hosts, name, aliases in rows:
        pk = {}
        for h in hosts:
            for p, f in links.get(h, {}).items():
                pk.setdefault(p, set()).update(f)
        for p, f in prev.get(name, {}).items():  # una web caída hoy no borra lo que ya sabíamos
            pk.setdefault(p, set()).update(f)
        brands.append({"n": name, "a": aliases, "d": sorted({reg_domain(h) for h in hosts}),
                       "p": {p: sorted(f) for p, f in sorted(pk.items())}})
    return brands


def main():
    os.makedirs(OUT, exist_ok=True)
    print("IOC stalkerware…")
    apps, c2, hashes = build_ioc()
    print(f"  {len(apps)} familias, {sum(len(a['p']) for a in apps)} paquetes, {sum(len(a['c']) for a in apps)} certificados, {len(hashes)} hashes, {len(c2)} dominios C2")
    print("Dominios maliciosos…")
    doms = build_domains(c2)
    print("Marcas (assetlinks)…")
    brands = build_brands()
    nb = sum(1 for b in brands if b["p"]); npk = sum(len(b["p"]) for b in brands)
    print(f"  {nb}/{len(brands)} marcas con certificados, {npk} paquetes")
    # mínimos de cordura: no publicar una base rota si una fuente cae
    if len(apps) < 50 or len(doms) < 50000 or nb < 40:
        print("Base incompleta, no se publica", file=sys.stderr); sys.exit(1)

    json.dump({"apps": apps}, open(os.path.join(OUT, "ioc.json"), "w"), separators=(",", ":"))
    json.dump(brands, open(os.path.join(OUT, "brands.json"), "w"), ensure_ascii=False, separators=(",", ":"))
    names = sorted(set(hashes.values()))
    idx = {n: i for i, n in enumerate(names)}
    with open(os.path.join(OUT, "hashes.bin"), "wb") as f:
        for h in sorted(hashes):
            f.write(bytes.fromhex(h)[:16] + struct.pack(">H", idx[hashes[h]]))
    json.dump(names, open(os.path.join(OUT, "hashnames.json"), "w"), ensure_ascii=False)
    hs = sorted({fnv64(d) for d in doms})
    with open(os.path.join(OUT, "domains.bin"), "wb") as f:
        f.write(struct.pack(f">{len(hs)}q", *hs))
    meta = {"version": int(time.strftime("%Y%m%d%H", time.gmtime())), "generated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            "families": len(apps), "hashes": len(hashes), "domains": len(hs), "brands": nb, "brandPackages": npk}
    json.dump(meta, open(os.path.join(OUT, "meta.json"), "w"))
    print(meta)


if __name__ == "__main__":
    main()
