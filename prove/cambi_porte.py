"""Riquadro "Cambi di porta": un cavo tolto o rimesso compare una volta sola, con switch, porta e chi c'era."""
import _base
import json, os, tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
ok = True; d = m.DemoNet(); a = m.App(tempfile.mktemp()); a.demo = d
ip = d.sw["sw-uffici-p2"][0]; mib = d.mibs[ip]; live = [(p, b) for p, b in d.adj["sw-uffici-p2"] if b not in d.sw]; (P, chi), (Q, altro) = live[0], live[1]
LIBERA = next(p for p in range(1, 49) if mib[m.IFT + (8, p + 100)] == 2)


def cavo(p, su): mib[m.IFT + (8, p + 100)] = 1 if su else 2
def nuovi(da): return [(e["kind"], e["port"], e["late"]) for e in list(a.portlog)[da:]]
def nome(p): return d.port_name("sw-uffici-p2", p)


def dico(cosa, avuto, atteso):
    global ok
    ok &= avuto == atteso; print("ok " if avuto == atteso else "NO ", cosa, avuto)


def scansione():
    a.start_scan()
    while a.scan["running"]:
        time.sleep(.05)


a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); scansione(); a.poll(); a.poll()
dico("rete ferma: nessun cambio", nuovi(0), [])
cavo(P, False); a.poll(); a.poll(); dico("cavo tolto", nuovi(0), [("down", nome(P), False)])
dico("chi c'era", bool(a.portlog[0]["dev"]), True); print("  ", a.portlog[0])
cavo(P, True); a.poll(); dico("cavo rimesso", nuovi(1), [("up", nome(P), False)])
cavo(LIBERA, True); a.poll(); dico("porta prima libera", nuovi(2), [("up", nome(LIBERA), False)])
cavo(Q, False); scansione(); dico("durante una scansione: non perso", (nuovi(3), a.wake.is_set()), ([], True)); a.poll(); a.poll()
dico("  segnalato subito dopo, una volta", (nuovi(3), bool(a.portlog[-1]["dev"])), ([("down", nome(Q), False)], True))
mib[m.STP + (P,)] = 2; a.poll(); mib[m.STP + (P,)] = 5; a.poll(); dico("Spanning Tree", [x[0] for x in nuovi(4)], ["block", "free"])
via = {k: mib.pop(k) for k in [k for k in mib if k[:len(m.IFT)] == m.IFT]}; a.poll(); mib.update(via); a.poll(); dico("lettura mancata: nessun falso", nuovi(6), [])

# archivio: i cambi restano dopo la chiusura; quelli avvenuti nel frattempo sono marcati
f = os.path.join(tempfile.mkdtemp(), "x.json"); a.path = f; m.App.__mro__[1].save(a); b2 = m.App(f); b2.demo = d
dico("riaperto: elenco conservato", len(b2.portlog), 6); cavo(P, False); b2.poll(); dico("cambiato a programma chiuso", (b2.portlog[-1]["kind"], b2.portlog[-1]["late"]), ("down", True)); cavo(P, True)

H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1500, height=850)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_selector("#mvL .ev"); L = lambda: pg.locator("#mvL .ev").all_text_contents()
    dico("righe nel riquadro", len(L()), 6); cavo(P, False); a.poll(); pg.wait_for_function("document.querySelectorAll('#mvL .ev').length===7", timeout=8000)
    t = L()[0]; dico("in cima l'ultimo", "sw-uffici-p2 · porta " in t and "spenta" in t and "C'era: " in t, True); print("  ", t)
    r = pg.evaluate("(()=>{const r=document.querySelector('#moves').getBoundingClientRect(),s=document.querySelector('#stage').getBoundingClientRect();return [Math.round(s.right-r.right),Math.round(r.top-s.top)]})()"); dico("in alto a destra", r, [12, 12])
    pg.wait_for_timeout(300); pg.screenshot(path=_base.TMP + "/cambi_porte.png")
    pg.locator("#mvL .linkish").first.click(); dico("clic: seleziona lo switch", pg.evaluate("N.get(sel).name"), "sw-uffici-p2")
    pg.click("#mvT"); dico("ridotto", pg.locator("#mvL").is_visible(), False); cavo(P, True); a.poll()
    pg.wait_for_function("document.querySelector('#mvT').textContent.includes('1 nuovo')", timeout=8000); dico("conta i nuovi", True, True)
    pg.reload(); pg.wait_for_selector("#mvT"); pg.wait_for_timeout(500); dico("resta ridotto", pg.locator("#mvL").is_visible(), False); pg.click("#mvT"); dico("riaperto", len(L()), 8)
    pg.set_viewport_size(dict(width=1000, height=700)); pg.wait_for_timeout(300)
    dico("non copre la legenda", pg.evaluate("document.querySelector('#legend').getBoundingClientRect().right<document.querySelector('#moves').getBoundingClientRect().left"), True); b.close()
print("tutto giusto" if ok else "SBAGLIATO")
