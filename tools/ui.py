#!/usr/bin/env python3
"""Mini-driver de interfaz por adb + uiautomator para la prueba en emulador.
ui.py tap "texto" | has "texto" | wait "texto" [seg] | gone "texto" [seg] | dump | shot nombre | type "texto" | scrolltap "texto"
"""
import subprocess, sys, re, time, os
import xml.etree.ElementTree as ET

def adb(*a, binary=False):
    r = subprocess.run(["adb", *a], capture_output=True)
    return r.stdout if binary else r.stdout.decode("utf-8", "replace")

def nodes():
    for _ in range(4):
        adb("shell", "uiautomator", "dump", "/sdcard/ui.xml")
        x = adb("shell", "cat", "/sdcard/ui.xml")
        try:
            return list(ET.fromstring(x).iter("node"))
        except Exception:
            time.sleep(1)
    return []

def find(text):
    best = None
    for n in nodes():
        t = (n.get("text") or "") + " " + (n.get("content-desc") or "")
        if text.lower() in t.lower():
            m = re.match(r"\[(\d+),(\d+)\]\[(\d+),(\d+)\]", n.get("bounds", ""))
            if m:
                x1, y1, x2, y2 = map(int, m.groups())
                if x2 > x1 and y2 > y1 and (best is None or len(t) < best[2]):
                    best = ((x1 + x2) // 2, (y1 + y2) // 2, len(t))
    return best

def tap(text):
    b = find(text)
    if not b:
        print("NO ENCONTRADO:", text); return False
    adb("shell", "input", "tap", str(b[0]), str(b[1])); time.sleep(1.2); return True

def main():
    cmd, arg = sys.argv[1], (sys.argv[2] if len(sys.argv) > 2 else "")
    secs = int(sys.argv[3]) if len(sys.argv) > 3 else 30
    if cmd == "tap": sys.exit(0 if tap(arg) else 1)
    if cmd == "scrolltap":
        for _ in range(8):
            if tap(arg): sys.exit(0)
            adb("shell", "input", "swipe", "500", "1500", "500", "700", "300"); time.sleep(1)
        sys.exit(1)
    if cmd == "has": sys.exit(0 if find(arg) else 1)
    if cmd == "wait":
        t = time.time()
        while time.time() - t < secs:
            if find(arg): sys.exit(0)
            time.sleep(2)
        print("TIMEOUT esperando:", arg); sys.exit(1)
    if cmd == "gone":
        t = time.time()
        while time.time() - t < secs:
            if not find(arg): sys.exit(0)
            time.sleep(3)
        print("TIMEOUT, sigue visible:", arg); sys.exit(1)
    if cmd == "dump":
        for n in nodes():
            if n.get("text"): print(n.get("text").replace("\n", " | "))
    if cmd == "shot":
        os.makedirs("out", exist_ok=True)
        open(f"out/{arg}.png", "wb").write(adb("exec-out", "screencap", "-p", binary=True))
    if cmd == "type":
        adb("shell", "input", "text", arg.replace(" ", "%s"))

main()
