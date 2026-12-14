#!/usr/bin/env python3
"""Genera la base de datos de amenazas de Centinela.
Uso: build_db.py <dir_salida>
Fuentes (todas públicas, sin clave):
  - AssoEchap/stalkerware-indicators (paquetes, certificados, hashes y C2 de stalkerware)
  - phishing.army, hagezi TIF medium + fake, urlhaus-filter (dominios de phishing/malware)
  - assetlinks.json de cada marca en tools/brands.txt (certificados oficiales de apps conocidas)
  - mvt-project/mvt-indicators (Amnistía Internacional, Citizen Lab…): dominios, hashes y paquetes de spyware mercenario
  - tools/data/android_c2.tsv.gz: servidores de control de ~240 familias de malware Android (Maltrail Trails, revisión MIT)
  - Exodus Privacy (ODbL): firmas de rastreadores publicitarios y de analítica
  - tools/rules.json: reglas de detección propias (código, certificados, listas de apps objetivo)
  - opcional, si existe ABUSE_CH_KEY: hashes de APK maliciosos recientes de MalwareBazaar (abuse.ch)
"""
import sys, os, json, csv, io, re, gzip, struct, time, urllib.request, urllib.parse, concurrent.futures as cf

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
MVT = "https://raw.githubusercontent.com/mvt-project/mvt-indicators/main/indicators.yaml"
EXODUS = "https://reports.exodus-privacy.eu.org/api/trackers"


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


MVT_NAMES = {"NSO Group Pegasus": "Pegasus (NSO Group)", "Surveillance campaign linked to mercenary spyware company": "spyware mercenario (campaña de 2023)",
             "NoviSpy (Serbia)": "NoviSpy", "Candiru (DevilsTongue)": "Candiru", "Quadream KingSpawn": "KingSpawn (QuaDream)"}


def short_name(n):
    n = re.sub(r"\s+Spyware$", "", re.sub(r"\s*Indicators of Compromise\s*", "", n)).strip()
    return MVT_NAMES.get(n, n)


def build_mvt():
    """Spyware mercenario (Pegasus, Predator…): [(nombre, dominios, hashes, paquetes, certs sha256)]."""
    out = []
    raw = get(MVT)
    if not raw:
        return out
    for b in re.split(r"\n  -\n", raw.decode("utf-8", "replace"))[1:]:
        m = re.search(r"name: (.+)", b)
        g = dict(re.findall(r"^\s{6}(owner|repo|branch|path): (.+)$", b, re.M))
        if not m or len(g) < 4 or "talkerware" in m.group(1) or "Cellebrite" in m.group(1):
            continue  # el stalkerware ya viene de Echap, con más detalle
        data = get(f"https://raw.githubusercontent.com/{g['owner']}/{g['repo']}/{g['branch']}/{g['path']}", timeout=60)
        if not data:
            continue
        doms, hashes, pkgs, certs = set(), set(), set(), set()
        try:
            for o in json.loads(data.decode("utf-8", "replace")).get("objects", []):
                pm = re.match(r"\[([a-z0-9:._-]+)\s*=\s*'([^']*)'\]", o.get("pattern", "")) if o.get("type") == "indicator" else None
                if not pm:
                    continue
                k, v = pm.group(1), pm.group(2).strip()
                if k == "domain-name:value" and DOM_RE.match(v.lower()) and v.lower() not in NEVER: doms.add(v.lower())
                elif k == "file:hashes.sha256" and re.fullmatch(r"[0-9a-fA-F]{64}", v): hashes.add(v.lower())
                elif k == "app:id" and re.fullmatch(r"[A-Za-z0-9_.]{6,}", v) and v.count(".") >= 1: pkgs.add(v)
                elif k == "app:cert.sha256" and re.fullmatch(r"[0-9a-fA-F]{64}", v): certs.add(v.upper())
        except Exception as e:
            print("  ! stix", g["path"], e, file=sys.stderr)
        if doms or hashes or pkgs or certs:
            out.append((short_name(m.group(1)), doms, hashes, pkgs, certs))
    return out


def build_c2(rules, mvt, stalker_c2):
    """Servidores de control con nombre de familia -> ([(nombre, tipo)], {dominio: índice})."""
    fam_type = {slug: t for t, slugs in rules.get("families", {}).items() for slug in slugs}
    names = rules.get("family_names", {})
    fams, idx, table = [], {}, {}
    def fid(name, typ):
        if (name, typ) not in idx:
            idx[(name, typ)] = len(fams); fams.append([name, typ])
        return idx[(name, typ)]
    for name, doms, _, _, _ in mvt:  # lo más grave primero: si un dominio está en dos fuentes gana la primera
        for d in doms:
            table.setdefault(d, fid(name, "spy"))
    n_mvt = len(table)
    path = os.path.join(HERE, "data", "android_c2.tsv.gz")
    if os.path.exists(path):
        for line in gzip.open(path, "rt", encoding="utf-8"):
            if line.startswith("#") or "\t" not in line:
                continue
            slug, d = line.rstrip("\n").split("\t", 1)
            if d in NEVER or d in stalker_c2 or not DOM_RE.match(d):
                continue
            name = names.get(slug) or slug[:1].upper() + slug[1:]
            table.setdefault(d, fid(name, fam_type.get(slug, "malware")))
    print(f"  {len(table)} servidores de control ({n_mvt} de spyware mercenario), {len(fams)} familias")
    return fams, table


def build_trackers():
    """Rastreadores de Exodus Privacy: [[nombre, categoría, [prefijos de clase en formato DEX]]]."""
    raw = get(EXODUS, timeout=60)
    out = []
    if not raw:
        return out
    try:
        for t in json.loads(raw.decode("utf-8", "replace")).get("trackers", {}).values():
            sigs = []
            for sg in (t.get("code_signature") or "").split("|"):
                sg = sg.strip().replace("\\.", ".")
                if len(sg) >= 9 and re.fullmatch(r"[A-Za-z0-9_.$]+", sg) and sg.count(".") >= 2:
                    sigs.append("L" + sg.replace(".", "/"))
            if sigs:
                cats = t.get("categories") or []
                cat = "ads" if "Advertisement" in cats else "profiling" if ("Profiling" in cats or "Identification" in cats) else "location" if "Location" in cats else "analytics" if "Analytics" in cats else "crash"
                out.append([t["name"].strip(), cat, sorted(set(sigs))])
    except Exception as e:
        print("  ! exodus", e, file=sys.stderr)
    return sorted(out)


def build_rules(brands, fams, trackers, prev_trackers):
    r = json.load(open(os.path.join(HERE, "rules.json"), encoding="utf-8"))
    bp = {b["n"]: list(b["p"]) for b in brands}
    targets = {}
    for name in r.get("target_brands", []):
        pk = set(p for p in bp.get(name, []) if not re.search(r"[._](debug|dev|beta|test|qa|stag\w*|internal|alpha|daily|demo|nightly|canary)$", p))
        pk.update(r.get("target_packages", {}).get(name, []))
        pk = sorted(p for p in pk if len(p) >= 8)[:6]
        if pk:
            targets[name] = pk
    return {"version": int(time.strftime("%Y%m%d%H", time.gmtime())), "rules": r["rules"], "certs": r.get("certs", []),
            "targets": targets, "types": r.get("family_types", {}), "fam": fams, "trackers": trackers or prev_trackers}


def build_mb(key):
    """APK maliciosos recientes de MalwareBazaar (necesita una Auth-Key gratuita de abuse.ch)."""
    out = {}
    try:
        req = urllib.request.Request("https://mb-api.abuse.ch/api/v1/", data=urllib.parse.urlencode({"query": "get_file_type", "file_type": "apk", "limit": "1000"}).encode(),
                                     headers={**UA, "Auth-Key": key})
        with urllib.request.urlopen(req, timeout=120) as resp:
            for it in json.loads(resp.read().decode("utf-8", "replace")).get("data") or []:
                h = (it.get("sha256_hash") or "").lower()
                if re.fullmatch(r"[0-9a-f]{64}", h):
                    out[h] = "Malware " + (it.get("signature") or "Android")
    except Exception as e:
        print("  ! MalwareBazaar", e, file=sys.stderr)
    return out


def prev_hashes():
    """Hashes ya publicados (solo los 16 primeros bytes): MalwareBazaar solo da los recientes, así que se acumulan."""
    out = {}
    try:
        d = os.environ.get("PREV_DIR", "")
        names = json.load(open(os.path.join(d, "hashnames.json"), encoding="utf-8"))
        raw = open(os.path.join(d, "hashes.bin"), "rb").read()
        for i in range(0, len(raw) - 17, 18):
            n = names[struct.unpack(">H", raw[i + 16:i + 18])[0]]
            if n.startswith("Malware "):
                out[raw[i:i + 16]] = n
    except Exception:
        pass
    return out


def main():
    os.makedirs(OUT, exist_ok=True)
    rules_src = json.load(open(os.path.join(HERE, "rules.json"), encoding="utf-8"))
    print("IOC stalkerware…")
    apps, c2, hashes = build_ioc()
    print(f"  {len(apps)} familias, {sum(len(a['p']) for a in apps)} paquetes, {sum(len(a['c']) for a in apps)} certificados, {len(hashes)} hashes, {len(c2)} dominios C2")
    print("Spyware mercenario (MVT)…")
    mvt = build_mvt()
    for name, doms, hs, pkgs, certs in mvt:
        for h in hs:
            hashes.setdefault(h, "Spyware " + name)
        if pkgs or certs:
            apps.append({"n": name, "t": "spyware", "p": sorted(pkgs), "c": [], "c256": sorted(certs), "d": []})
    print(f"  {len(mvt)} campañas, {sum(len(m[1]) for m in mvt)} dominios, {sum(len(m[2]) for m in mvt)} hashes, {sum(len(m[3]) for m in mvt)} paquetes")
    print("Servidores de control de malware Android…")
    fams, c2table = build_c2(rules_src, mvt, c2)
    short = {bytes.fromhex(h)[:16]: n for h, n in hashes.items()}
    key = os.environ.get("ABUSE_CH_KEY", "").strip()
    if key:
        print("MalwareBazaar…")
        mb = build_mb(key)
        old = prev_hashes()
        print(f"  {len(mb)} APK recientes, {len(old)} acumulados")
        for k, n in list(old.items())[-60000:]:
            short.setdefault(k, n)
        for h, n in mb.items():
            short.setdefault(bytes.fromhex(h)[:16], n)
    print("Dominios maliciosos…")
    doms = build_domains(c2)
    print("Marcas (assetlinks)…")
    brands = build_brands()
    nb = sum(1 for b in brands if b["p"]); npk = sum(len(b["p"]) for b in brands)
    print(f"  {nb}/{len(brands)} marcas con certificados, {npk} paquetes")
    print("Rastreadores (Exodus Privacy)…")
    prev_tr = []
    try:
        prev_tr = json.load(open(os.path.join(os.environ.get("PREV_DIR", ""), "rules.json"), encoding="utf-8")).get("trackers", [])
    except Exception:
        pass
    rules = build_rules(brands, fams, build_trackers(), prev_tr)
    print(f"  {len(rules['trackers'])} rastreadores, {len(rules['rules'])} reglas, {len(rules['targets'])} marcas objetivo")
    # mínimos de cordura: no publicar una base rota si una fuente cae
    if len(apps) < 50 or len(doms) < 50000 or nb < 40 or len(c2table) < 50000:
        print("Base incompleta, no se publica", file=sys.stderr); sys.exit(1)

    json.dump({"apps": apps}, open(os.path.join(OUT, "ioc.json"), "w"), separators=(",", ":"))
    json.dump(brands, open(os.path.join(OUT, "brands.json"), "w"), ensure_ascii=False, separators=(",", ":"))
    json.dump(rules, open(os.path.join(OUT, "rules.json"), "w"), ensure_ascii=False, separators=(",", ":"))
    names = sorted(set(short.values()))
    idx = {n: i for i, n in enumerate(names)}
    with open(os.path.join(OUT, "hashes.bin"), "wb") as f:
        for h in sorted(short):
            f.write(h + struct.pack(">H", idx[short[h]]))
    json.dump(names, open(os.path.join(OUT, "hashnames.json"), "w"), ensure_ascii=False)
    hs = sorted({fnv64(d) for d in doms})
    with open(os.path.join(OUT, "domains.bin"), "wb") as f:
        f.write(struct.pack(f">{len(hs)}q", *hs))
    ch = {}
    for d, i in c2table.items():
        ch.setdefault(fnv64(d), i)
    with open(os.path.join(OUT, "c2.bin"), "wb") as f:
        for h in sorted(ch):
            f.write(struct.pack(">qH", h, ch[h]))
    meta = {"version": int(time.strftime("%Y%m%d%H", time.gmtime())), "generated": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
            "families": len(apps), "hashes": len(short), "domains": len(hs), "brands": nb, "brandPackages": npk,
            "c2": len(ch), "c2families": len(fams), "rules": len(rules["rules"]), "trackers": len(rules["trackers"])}
    json.dump(meta, open(os.path.join(OUT, "meta.json"), "w"))
    print(meta)


if __name__ == "__main__":
    main()
