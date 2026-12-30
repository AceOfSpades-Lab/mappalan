"""Gateway: il MAC del gateway e i 12 prima e dopo diventano un solo dispositivo, con un cavo per ogni porta."""
import _base
import sys, tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
ok = True


def dico(cosa, avuto, atteso):
    global ok
    ok &= avuto == atteso; print("ok " if avuto == atteso else "NO ", cosa, avuto if avuto == atteso else (avuto, "atteso", atteso))


def scansione(a):
    a.start_scan()
    while a.scan["running"]: time.sleep(.05)
    if a.scan["error"]: print("  ", a.scan["error"])


def rete(interfacce=(), cambia=None):
    d = m.DemoNet(interfacce)
    if cambia: cambia(d); d.mibs.update({v[0]: d._switch_mib(n) for n, v in d.sw.items()})
    a = m.App(tempfile.mktemp()); a.demo = d; a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); scansione(a); return a


def porte(a):
    g = next((n for n in a.nodes.values() if n.get("gateway")), None)
    if not g: return None
    return sorted((a.title(o), a.demo.port_name(a.nodes[o]["name"], p - 100) if p else None) for l in a.links for x, o, p in ((l["a"], l["b"], l["bp"]), (l["b"], l["a"], l["ap"])) if x == g["id"])


def radice(a): return a.title(a.root_choice) if a.root_choice else None


TRE = [("sw-core", 94, 1), ("sw-core", 92, 2), ("sw-core", 70, -3)]; C = [("sw-core", x) for x in ("C22", "D20", "D22", "D24")]
a = rete(TRE); dico("quattro porte", porte(a), C); dico("radice alla prima mappa", radice(a), "sw-core")
dico("nome e MAC", [(n["name"], len(n["macs"])) for n in a.nodes.values() if n.get("gateway")], [("Gateway", 4)])
dico("nessun doppione", [n["name"] for n in a.nodes.values() if n["name"].startswith("fw-")], [])
a.root_choice = next(i for i, n in a.nodes.items() if n["name"] == "sw-magazzino"); scansione(a); dico("radice scelta a mano: resta", radice(a), "sw-magazzino")
dico("anche il dodicesimo, non il tredicesimo", porte(rete([("sw-core", 94, 12), ("sw-core", 92, 13), ("sw-core", 90, -12), ("sw-core", 88, -13)])), [("sw-core", x) for x in ("D18", "D22", "D24")])
def vicino(d): d.h["fw-porta2"] = ("192.168.10.77", d.h["fw-porta2"][1]); d.byip["192.168.10.77"] = "fw-porta2"
dico("MAC vicino con un IP suo nella rete: e' un altro apparato", porte(rete(TRE, vicino)), [("sw-core", x) for x in ("C22", "D20", "D24")])
dico("due interfacce sulla stessa porta", porte(rete([("sw-core", 96, 1), ("sw-core", 94, 2)])), [("sw-core", "D22"), ("sw-core", "D24")])
dico("su due switch", porte(rete([("sw-core", 94, 1), ("sw-produzione", 12, 2)])), [("sw-core", "D22"), ("sw-core", "D24"), ("sw-produzione", "port12")])
a = rete([("mini-switch", 7, 1)]); dico("una dietro a uno switch non gestito", porte(a), [("Switch non gestito", None), ("sw-core", "D24")])
def coppia(altro=""):
    def f(d):                                  # due firewall in coppia: MAC virtuale e fisico sulla stessa porta
        for k, x in (("fw-gateway", "00:09:0f:09:05:01"), ("fw-porta2", "00:09:0f:09:05:02"), ("fw-porta3", "e8:ed:d6:11:22:33")): d.h[k] = (d.h[k][0], x)
        if altro: d.h["fw-porta3"] = (altro, "e8:ed:d6:11:22:33"); d.byip[altro] = "fw-porta3"
    return f
STESSA = [("sw-core", 94, 1), ("sw-core", 94, 2)]
a = rete(STESSA, coppia()); dico("coppia: MAC virtuale e fisico sulla stessa porta", porte(a), [("sw-core", "D22"), ("sw-core", "D24")])
dico("coppia: stesso produttore ma con un IP suo, resta a parte", porte(rete(STESSA, coppia("192.168.10.78"))), [("Switch non gestito", None), ("sw-core", "D24")])
def gemello(due, vlan=None):                      # attivo su D24, D22 e D20 (virtuale e fisico); due: porte e MAC della seconda unita'
    def f(d):
        for k, x in dict(zip(["fw-gateway"] + ["fw-porta%d" % i for i in range(2, 9)], ["00:09:0f:09:05:01", "00:09:0f:09:05:02", "00:09:0f:09:05:03", "e8:ed:d6:11:22:33", "e8:ed:d6:11:22:34"] + due)).items(): d.h[k] = (d.h[k][0], x)
    return f
PORTE = [("sw-core", x, 1) for x in (94, 92, 94, 92)]
def riserva(a): return next(([(a.demo.port_name("sw-core", (l["ap"] or l["bp"]) - 100)) for l in a.links if n["id"] in (l["a"], l["b"])] for n in a.nodes.values() if n.get("standby")), None)
def ordina(x): return x and sorted(x)
a = rete(PORTE + [("sw-core", 90, 1), ("sw-core", 70, 1)], gemello(["38:c0:ea:11:22:0e", "38:c0:ea:11:22:0f"]))
dico("HA: riserva pari ai MAC fisici", (ordina(riserva(a)), porte(a)), (["C22", "D18"], [("sw-core", x) for x in ("D20", "D22", "D24")]))
dico("  un solo gateway attivo", [n["name"] for n in a.nodes.values() if n.get("gateway")], ["Gateway", "Gateway in stand-by"])
a = rete(PORTE + [("sw-core", x, 1) for x in (90, 70, 68)], gemello(["38:c0:ea:11:22:0e", "38:c0:ea:11:22:0f", "38:c0:ea:11:22:10"])); dico("HA: riserva pari ai MAC vicini al gateway (3 e 3)", ordina(riserva(a)), ["C20", "C22", "D18"])
a = rete(PORTE + [("sw-core", 90, 1)], gemello(["38:c0:ea:11:22:0e"])); dico("numero diverso: nessuna riserva", riserva(a), None)
a = rete(PORTE + [("sw-core", 90, 1), ("sw-core", 70, 1)], gemello(["38:c0:ea:11:22:0e", "38:c0:ea:11:22:3f"])); dico("MAC lontani fra loro: nessuna riserva", riserva(a), None)
a = rete(PORTE + [("sw-core", 90, 1), ("sw-core", 70, 1)], gemello(["00:1b:21:11:22:0e", "00:1b:21:11:22:0f"])); dico("altro produttore: nessuna riserva", riserva(a), None)
def ignoti(d):                                  # MAC fisici con un prefisso che l'elenco dei produttori non conosce
    gemello(["fc:ff:ff:11:22:0e", "fc:ff:ff:11:22:0f"])(d)
    for k, x in (("fw-porta4", "fc:ff:ff:44:55:33"), ("fw-porta5", "fc:ff:ff:44:55:34")): d.h[k] = (d.h[k][0], x)
a = rete(PORTE + [("sw-core", 90, 1), ("sw-core", 70, 1)], ignoti)
dico("HA: produttore dei MAC fisici non noto", (ordina(riserva(a)), porte(a)), (["C22", "D18"], [("sw-core", x) for x in ("D20", "D22", "D24")]))
def uno(d): ignoti(d); d.h["fw-porta5"] = ("", "00:1b:21:44:55:34")
a = rete(PORTE + [("sw-core", 90, 1), ("sw-core", 70, 1)], uno); dico("un solo apparato sconosciuto sulla porta: resta a parte", (riserva(a), len(porte(a))), (None, 3))
a = rete(PORTE + [("sw-core", 90, 1), ("sw-magazzino", 3, 1)], gemello(["38:c0:ea:11:22:0e", "38:c0:ea:11:22:0f"])); HA = a
dico("HA: riserva su un altro switch", [len([l for l in a.links if n["id"] in (l["a"], l["b"])]) for n in a.nodes.values() if n.get("standby")], [2])
nd = {"s": dict(id="s", type="switch", snmp=True, macs=["02:00:00:00:00:01"], ips=[], ports=[dict(i=k, name="P%d" % k, heard=v, type=6, logical=False, lag=None, untag=v, tag="", pvid=None, quiet=False, oper=1, admin=1, stp=5) for k, v in ((1, "10"), (2, "20"), (3, "10"), (4, "99"))])}
for i, x in (("g", "00:09:0f:09:05:01"), ("h", "00:09:0f:09:05:02"), ("p", "38:c0:ea:11:22:0e"), ("q", "38:c0:ea:11:22:0f")): nd[i] = dict(id=i, type="host", snmp=False, macs=[x], ips=[], name="", ports=[])
import copy
n2 = copy.deepcopy(nd); n2["h"]["ips"] = ["192.168.10.1"]; ls = [dict(a="s", ap=k + 1, b=i, bp=None, via="mac", approx=False) for k, i in enumerate("ghpq")]
m.mark_gateway(n2, ls, "192.168.10.1", "00:09:0f:09:05:01"); dico("MAC vicino con lo stesso IP del gateway: e' il gateway", "h" in n2, False)
for v, atteso in (("99", False), ("20", True)):
    n2 = copy.deepcopy(nd); n2["s"]["ports"][3]["heard"] = v; ls = [dict(a="s", ap=k + 1, b=i, bp=None, via="mac", approx=False) for k, i in enumerate("ghpq")]
    m.mark_gateway(n2, ls, "192.168.10.1", "00:09:0f:09:05:01"); dico("VLAN uguali" if atteso else "VLAN diverse: nessuna riserva", any(n.get("standby") for n in n2.values()), atteso)
def con_vlan(mute, pvid={96: 100, 94: 300, 92: 70, 90: 300, 70: 70}):    # VLAN vere sulle porte di sw-core; mute: accese senza nessun MAC
    def f(d):
        gemello(["38:c0:ea:11:22:0e", "38:c0:ea:11:22:0f"])(d); vecchia = d._switch_mib
        def mib(n):
            x = vecchia(n)
            if n != "sw-core": return x
            tutte = {**pvid, **mute}; Q = m.QBRIDGE + (4, 3, 1)
            for c in (2, 4):
                x[Q + (c, 10)] = bytes(b & ~sum(0x80 >> k for k in range(8) if o * 8 + k + 1 in tutte) for o, b in enumerate(x[Q + (c, 10)]))
                for v in set(tutte.values()): x[Q + (c, v)] = bytes(sum(0x80 >> k for k in range(8) if tutte.get(o * 8 + k + 1) == v) for o in range(12))
            for v in set(tutte.values()): x[Q + (1, v)] = b"VLAN%d" % v
            for p, v in tutte.items(): x[m.QBRIDGE + (4, 5, 1, 1, p)] = v
            for p in mute: x[m.IFT + (8, p + 100)] = 1
            return x
        d._switch_mib = mib
    return f
def probabili(a):
    n = next(n for n in a.nodes.values() if n.get("standby")); nome = lambda i: a.demo.port_name("sw-core", i - 100)
    return [nome(l["ap"]) for l in a.links if l.get("guess")], [(x["vlan"], [nome(i) for s, i in x["ports"]]) for x in n["maybe"]]
HA6 = PORTE + [("sw-core", 90, 1), ("sw-core", 70, 1)]
dico("porta muta con la stessa VLAN: probabile", probabili(rete(HA6, con_vlan({86: 100}))), (["D14"], []))
MUTA = a = rete(HA6, con_vlan({86: 100})); dico("  non e' un gateway attivo in piu'", len(porte(a)), 3)
dico("due candidate per una porta: solo elencate", probabili(rete(HA6, con_vlan({86: 100, 84: 100}))), ([], [("100", ["D12", "D14"])]))
dico("altra VLAN: nessuna candidata", probabili(rete(HA6, con_vlan({86: 55}))), ([], [("100", [])]))
HA7, V7 = PORTE + [("sw-core", 70, 1), ("sw-core", 68, 1)], {96: 100, 94: 300, 92: 70, 70: 300, 68: 70}    # D22-C22 e D20-C20: stesso numero
dico("due candidate, coppie con lo stesso numero: vale quella", probabili(rete(HA7, con_vlan({72: 100, 84: 100}, V7))), (["C24"], []))
dico("  nessuna ha lo stesso numero: solo elencate", probabili(rete(HA7, con_vlan({86: 100, 84: 100}, V7))), ([], [("100", ["D12", "D14"])]))
dico("  coppie senza una regola: solo elencate", probabili(rete(HA6, con_vlan({72: 100, 84: 100}))), ([], [("100", ["C24", "D12"])]))
dico("  una sola candidata con un altro numero: probabile", probabili(rete(HA7, con_vlan({86: 100}, V7))), (["D14"], []))
def nel_core(d): d.gateway = lambda: d.sw["sw-core"][0]
a = rete(TRE, nel_core); dico("gateway = switch gestito", [n["name"] for n in a.nodes.values() if n.get("gateway")], ["sw-core"]); dico("  radice", radice(a), "sw-core")
def ignoto(d): d.gateway = lambda: ""
a = rete(TRE, ignoto); dico("gateway non noto", (porte(a), radice(a)), (None, None))

STORTE = "[...document.querySelectorAll('#view path[data-cable]')].filter(p=>{const q=p.getAttribute('d').match(/-?[\\d.]+ -?[\\d.]+/g).map(t=>t.split(' ').map(Number));return q.some((c,i)=>i&&Math.abs(c[0]-q[i-1][0])>.6&&Math.abs(c[1]-q[i-1][1])>.6)}).length"
a = rete(TRE); a.poll(); a.poll(); H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1360, height=800), device_scale_factor=1.5, color_scheme="light"); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_function("S.nodes.length>0"); pg.wait_for_timeout(600); pg.evaluate("document.querySelector('#dPick').open&&document.querySelector('#dPick').close()"); pg.wait_for_timeout(300)
    G = "S.nodes.find(isGate).id"; CAVI = "findRoutes().filter(w=>w.a===%s||w.b===%s)" % (G, G)
    dico("cavi disegnati", pg.evaluate(CAVI + ".length"), 4); dico("storti", pg.evaluate(STORTE), 0); dico("sovrapposti", pg.evaluate("findRoutes().filter(w=>w.soft).length"), 0)
    pg.evaluate("setHosts(true);layout();draw();fit()"); pg.wait_for_timeout(300); pg.screenshot(path=_base.TMP + "/gateway_1.png")
    pg.evaluate("setHosts(false);layout();draw();fit()"); dico("visibile anche con Host spento", pg.evaluate("pos.has(%s)" % G), True)
    dico("a sinistra della radice", pg.evaluate("pos.get(%s).x<pos.get(S.root).x" % G), True); dico("conta degli switch", pg.locator("#counts").text_content().split(" ")[0], "5")
    pg.locator('#view [data-id]', has_text="Gateway").first.click(); pg.wait_for_timeout(300); pg.screenshot(path=_base.TMP + "/gateway_2.png"); dico("dettagli", pg.locator("#det").text_content().count("porta"), 4)
    r = pg.locator('#view [data-id]', has_text="Gateway").first.bounding_box(); x, y = r["x"] + 40, r["y"] + 12; pg.mouse.move(x, y); pg.mouse.down(); pg.mouse.move(x + 180, y + 260, steps=12); pg.mouse.up(); pg.wait_for_timeout(900)
    dico("spostato: cavi", (pg.evaluate(CAVI + ".length"), pg.evaluate(STORTE), pg.evaluate("findRoutes().filter(w=>w.soft).length")), (4, 0, 0)); pg.evaluate("fit()"); pg.wait_for_timeout(300); pg.screenshot(path=_base.TMP + "/gateway_3.png"); b.close()
def foto(a, nome, controlli):
    a.poll(); a.poll(); H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
    with sync_playwright() as p:
        b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1360, height=800), device_scale_factor=1.5, color_scheme="light"); pg.on("pageerror", lambda e: dico("errore nella pagina", str(e), ""))
        pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_function("S.nodes.length>0"); pg.wait_for_timeout(600)
        pg.evaluate("document.querySelectorAll('dialog[open]').forEach(d=>d.close());setHosts(false);layout();draw()"); pg.locator("#view [data-id]", has_text="stand-by").first.click(); pg.evaluate("fit()"); pg.wait_for_timeout(400)
        pg.screenshot(path=_base.TMP + "/" + nome); controlli(pg); b.close()
def con_probabile(pg):
    dico("scritta sul cavo", pg.locator("#view [data-gate-label]", has_text="D14").all_text_contents(), ["D14?"]); dico("spiegazione", any("probabile" in x for x in pg.locator("#view path[data-extra] title").all_text_contents()), True)
    dico("tratteggiato", pg.locator('#view path[stroke-dasharray="3 4"]').count(), 1); dico("storti", pg.evaluate(STORTE), 0)
    dico("sovrapposti", pg.evaluate("findRoutes().filter(w=>w.soft).length"), 0); dico("dettagli", pg.locator("#det").text_content().count("(probabile"), 1)
foto(MUTA, "gateway_4.png", con_probabile)
foto(rete(HA6, con_vlan({86: 100, 84: 100})), "gateway_5.png", lambda pg: dico("elenco nei dettagli", "candidate sw-core D12, sw-core D14" in pg.locator("#det").text_content(), True))
print("tutto giusto" if ok else "SBAGLIATO")
