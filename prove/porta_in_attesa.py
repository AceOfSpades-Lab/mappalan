"""Una porta bloccata che indica se stessa si segnala solo se dura; un cavo fra due porte dello stesso switch, subito."""
import _base
import tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
a = m.App(tempfile.mktemp()); d = m.DemoNet(); a.demo = d
ip, base = d.sw["sw-uffici-p2"][:2]; mib = d.mibs[ip]
def blocca(p, altra):
    mib[m.STP + (p,)] = 2
    mib[m.STP[:-1] + (8, p)] = b"\x80\x00" + bytes.fromhex(base.replace(":", ""))
    mib[m.STP[:-1] + (9, p)] = (0x8000 | altra).to_bytes(2, "big")
def scansione():
    a.start_scan()
    while a.scan["running"]:
        time.sleep(.05)
def stato(bp):
    n = next(n for n in a.nodes.values() if n["ip"] == ip)
    return next(p["stp"] for p in n["ports"] if p.get("bp") == bp)
a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()])
uso = [p for p, b in d.adj["sw-uffici-p2"] if b not in d.sw]; X, Y = uso[0], uso[1]
blocca(X, X); blocca(Y, uso[2]); scansione()
real, ora = time.time, [0]; m.time.time = lambda: real() + ora[0]
visti = [(stato(X), stato(Y))]
for ora[0] in (0, 30, 50, 70):
    a.poll(); visti.append((stato(X), stato(Y)))
print("se dura:", visti)
ok = visti == [(3, 2)] * 4 + [(2, 2)]
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1500, height=850)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_timeout(1500)
    righe = [t for t in pg.locator("#view [data-balloon]").all_text_contents() if "anello" in t]; giri = pg.locator("#view [data-self]").count(); b.close()
print(righe, "| cavi su se stesso:", giri)
ok &= len(righe) == 1 and "possibile anello oltre questa porta" in righe[0] and "questo stesso switch" in righe[0] and giri == 1
mib[m.STP + (X,)] = 5; a.poll(); aperta = stato(X)
blocca(X, X); a.poll(); print("aperta:", aperta, "| di nuovo in attesa:", stato(X)); ok &= (aperta, stato(X)) == (5, 3)
print("tutto giusto" if ok else "SBAGLIATO")
