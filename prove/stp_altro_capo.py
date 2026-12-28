"""Porta bloccata: altro capo giusto anche con numeri di porta diversi fra Spanning Tree e SNMP, e con uno switch
intermedio che ha Spanning Tree spento e lascia passare i messaggi degli altri."""
import _base
import tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
S = m.STP[:-1]; ok = True


def rete(spostati=0, spento=False, muto=False):
    """Bloccata: sw-uffici-p2 porta 40. Il riferimento e' sw-magazzino, porta 23 (il cavo verso sw-produzione) o 15 (libera)."""
    d = m.DemoNet(); mag, p2, pro = (d.mibs[d.sw[n][0]] for n in ("sw-magazzino", "sw-uffici-p2", "sw-produzione"))
    ident = lambda n: b"\x80\x00" + bytes.fromhex(d.sw[n][1].replace(":", "")); num = lambda n: (0x8000 | n).to_bytes(2, "big")
    base = 23 if spento else 15
    mag[m.STP + (15,)] = 5
    if not muto:                                          # lo switch dichiara i numeri delle proprie porte
        for p in range(1, 25):
            if mag[m.STP + (p,)] == 5:
                mag[S + (8, p)] = ident("sw-magazzino"); mag[S + (9, p)] = num(p + spostati)
    if spento:
        for o in [o for o in pro if o[:len(S)] == S]:
            del pro[o]
    p2[m.STP + (40,)] = 2; p2[S + (8, 40)] = ident("sw-magazzino"); p2[S + (9, 40)] = num(base + spostati)
    for t in (m.IFT + (8, 140),):
        p2[t] = 1
    a = m.App(tempfile.mktemp()); a.demo = d
    a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); a.start_scan()
    while a.scan["running"]:
        time.sleep(.05)
    return a


def capo(a):
    n = next(n for n in a.nodes.values() if n["name"] == "sw-uffici-p2"); e = next(p["peer"] for p in n["ports"] if p["i"] == 140)
    o = a.nodes.get(e["id"], {}); return o.get("name"), next((p["name"] for p in o.get("ports", []) if p["i"] == e["port"]), None)


def dico(cosa, avuto, atteso):
    global ok
    ok &= avuto == atteso; print("ok " if avuto == atteso else "NO ", cosa, avuto)


for cosa, arg, atteso in (("numeri uguali", {}, ("sw-magazzino", "port15")), ("numeri non dichiarati", dict(muto=True), ("sw-magazzino", "port15")),
                          ("numeri spostati di 1", dict(spostati=1), ("sw-magazzino", "port15")),
                          ("intermedio spento", dict(spento=True), ("sw-produzione", None)),
                          ("intermedio spento e numeri spostati", dict(spento=True, spostati=1), ("sw-produzione", None))):
    a = rete(**arg); dico(cosa, capo(a), atteso); a.poll(); dico("  anche dopo il monitoraggio", capo(a), atteso)
print([r for r in a.diagnose("192.168.10.5").split("\n") if "Numeri" in r][0][:150])
P = [(1, 2), (2, 3)]
dico("porta in attesa con numeri spostati", (m.echo_port(("x", 9), {"x"}, 8, P), m.echo_port(("x", 3), {"x"}, 8, P)), (True, False))
dico("porta in attesa con numeri uguali", (m.echo_port(("x", 8), {"x"}, 8, [(1, 1)]), m.echo_port(("x", 1), {"x"}, 8, [(1, 1)])), (True, False))
dico("numeri ripetuti ignorati", m.own_ids({1: ("x", 5), 2: ("x", 5)}, {"x"}), {})
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1500, height=850)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_timeout(1500); t = " ".join(pg.locator("#view [data-balloon]").all_text_contents())
    linea = pg.evaluate("[...document.querySelectorAll('#view [data-stp]')].some(e=>N.get(e.dataset.from)?.name==='sw-uffici-p2'&&N.get(e.dataset.to)?.name==='sw-produzione')")
    pg.screenshot(path=_base.TMP + "/altro_capo.png"); b.close()
dico("fumetto", "Gi1/0/40 → sw-produzione (porta non nota, Spanning Tree spento)" in t, True); dico("linea gialla fino allo switch giusto", linea, True)
print("tutto giusto" if ok else "SBAGLIATO")
