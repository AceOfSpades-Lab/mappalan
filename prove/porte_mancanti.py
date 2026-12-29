"""Uno switch occupato che smette di rispondere a meta' tabella: le porte devono esserci tutte, e quelle aggregate
devono avere il loro nome e aprirsi con le VLAN."""
import _base
import importlib.util, sys, tempfile, threading, time
sp = importlib.util.spec_from_file_location("mappalan", sys.argv[1] if len(sys.argv) > 1 else _base.PROGRAMMA)
m = importlib.util.module_from_spec(sp); sys.modules["mappalan"] = m; sp.loader.exec_module(m)
import rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
ok = True


def check(che, vero, altro=""):
    global ok
    ok &= bool(vero); print("ok " if vero else "NO ", che, "" if vero else altro)


d = m.DemoNet(); ip, base = d.sw["sw-uffici-p2"][:2]; mib = d.mibs[ip]; b6 = bytes.fromhex(base.replace(":", ""))
su = next(p for p, b in d.adj["sw-uffici-p2"] if b in d.sw); AGG, NUM = 900, 55
mib.update({m.IFT + (2, AGG): b"Bridge-Aggregation4", m.IFT + (3, AGG): 161, m.IFT + (5, AGG): 2 * 10**9, m.IFT + (6, AGG): b6, m.IFT + (7, AGG): 1,
            m.IFT + (8, AGG): 1, m.IFX + (1, AGG): b"Bridge-Aggregation4", m.IFX + (15, AGG): 2000, m.BRIDGE + (1, 4, 1, 2, NUM): AGG,
            m.BRIDGE + (1, 2, 0): 49, m.IFT[:-2] + (1, 0): sum(k[:len(m.IFT) + 1] == m.IFT + (2,) for k in mib) + 1})
mib.pop(m.LAG + (su + 100,), None)
for k in [k for k in mib if k[:len(m.QBRIDGE) + 4] == m.QBRIDGE + (2, 2, 1, 2) or k[:len(m.BRIDGE) + 4] == m.BRIDGE + (4, 3, 1, 2)]:
    if mib[k] == su:
        mib[k] = NUM                                       # i MAC si vedono sull'aggregazione, col suo numero di bridge
for t in ((4, 3, 1, 2), (4, 3, 1, 4)):                     # stesse VLAN della porta di prima
    for k in [k for k in mib if k[:len(m.QBRIDGE) + 4] == m.QBRIDGE + t]:
        v = bytearray(mib[k].ljust(8, b"\0"))
        if v[(su - 1) // 8] & 0x80 >> (su - 1) % 8:
            v[(NUM - 1) // 8] |= 0x80 >> (NUM - 1) % 8
        mib[k] = bytes(v)
keys = sorted(mib); PIENO = {k[-1] for k in mib if k[:len(m.IFT) + 1] == m.IFT + (3,)}
guasti, calls, vero = {}, [0], m.collect


def risposta(ip_, comm, pdu, oids, version=1, a=0, b=0, timeout=1, retries=1, port=161):
    """Come lo switch: guasti = {inizio tabella: (dopo quante righe si ferma, quante richieste lascia cadere)}."""
    import bisect
    o = tuple(oids[0]); calls[0] += 1
    if pdu == 0:
        return [(o, mib.get(o, m.END))]
    for t, g in guasti.items():
        if o[:len(t)] == t and len(o) > len(t) and sum(k[:len(t)] == t and k <= o for k in keys) >= g[0] and g[1] > 0:
            g[1] -= 1; return None
    k = bisect.bisect_right(keys, o); out = [(x, mib[x]) for x in keys[k:k + (b if pdu == 5 else 1)]]
    for t, g in guasti.items():                            # la risposta finisce dove lo switch si ferma
        if g[1] > 0:
            mie = [k for k in keys if k[:len(t)] == t]; out = [x for x in out if x[0] not in mie[g[0]:]] or out[:1]
    return out or [(o, m.END)]


m.snmp_request = risposta; dormi = time.sleep; m.time.sleep = lambda s: dormi(min(s, .01))
T, S8, P = m.IFT + (3,), m.IFT + (8,), m.BRIDGE + (1, 4, 1, 2)
def leggi(**g):
    guasti.clear(); guasti.update({dict(tipo=T, stato=S8, porte=P)[k]: list(v) for k, v in g.items()}); calls[0] = 0
    return vero(m.RealNet(), ip, "public")


sano = leggi(); n0 = calls[0]
def uguale(x):
    return {i: (f["name"], f["type"], f["oper"]) for i, f in x["ifs"].items()} == {i: (f["name"], f["type"], f["oper"]) for i, f in sano["ifs"].items()} \
        and x["fdb"] == sano["fdb"] and x["tag"] == sano["tag"]
check("lettura buona: tutte le porte e l'aggregazione", PIENO <= set(sano["ifs"]) and AGG in {p for p, _ in sano["fdb"].values()})
for nome, g in (("si ferma per poco", dict(tipo=(12, 4), stato=(20, 4), porte=(10, 4))), ("si ferma a lungo", dict(tipo=(12, 9), stato=(12, 9), porte=(12, 9))),
                ("non va mai oltre", dict(tipo=(12, 10**6), stato=(12, 10**6), porte=(12, 10**6)))):
    x = leggi(**g)
    check(nome, uguale(x), "porte senza tipo: %d su %d | porte con MAC: %s" % (sum(not f["type"] for f in x["ifs"].values()), len(x["ifs"]), sorted({p for p, _ in x["fdb"].values()})[-3:]))
    check(nome + ": richieste contenute", calls[0] < n0 * 4 + 300, calls[0])
guasti.clear(); m.time.sleep = dormi

a = m.App(tempfile.mktemp()); a.demo = d
m.collect = lambda net, i, c: leggi(tipo=(12, 4), porte=(12, 4)) if i == ip else vero(net, i, c)
a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); a.start_scan()
while a.scan["running"]:
    dormi(.05)
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1500, height=850)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_function("S.nodes.length>30"); pg.wait_for_timeout(600)
    i = next(n["id"] for n in a.nodes.values() if n["ip"] == ip)
    n = pg.evaluate("i=>parts(N.get(i)).groups.flatMap(g=>g.ports).length", i); check("frontale: 48 porte", n == 48, n)
    e = pg.locator('#view text[data-port="%s|%d"]' % (i, AGG)); check("etichetta dell'aggregazione sulla mappa", e.count() and "BAGG4" in e.first.text_content(), e.all_text_contents())
    pg.screenshot(path=_base.TMP + "/porte_mappa.png")
    if e.count():
        e.first.click(force=True); pg.wait_for_timeout(300); t = pg.inner_text("#pop") if pg.is_visible("#pop") else ""
        check("clic: VLAN untagged e tagged", "Untagged" in t and "Tagged" in t and "10" in t, t); pg.screenshot(path=_base.TMP + "/porte_mancanti.png")
    b.close()
print("tutto giusto" if ok else "DA CONTROLLARE"); sys.exit(not ok)
