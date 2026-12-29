"""Switch sistemati a mano: aggiungendone o togliendone uno, o cambiando la radice, gli altri restano dove sono."""
import _base
import sys, tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
f = tempfile.mktemp(); a = m.App(f); d = m.DemoNet(); a.demo = d; IP = {n: v[0] for n, v in d.sw.items()} if not isinstance(d.sw, list) else {}
def scansione(nomi):
    a.settings["selected"] = [IP[n] for n in nomi]; a.start_scan()
    while a.scan["running"]:
        time.sleep(.05)
a.settings["ranges"] = "192.168.10.0/24"; TUTTI = list(IP); ok = True
def dico(cosa, avuto, atteso=True):
    global ok
    ok &= avuto == atteso; print("ok " if avuto == atteso else "NO ", cosa, "" if avuto == atteso else (avuto, atteso))
DOVE = "Object.fromEntries([...pos].filter(([k])=>isBox(N.get(k))).map(([k,p])=>[N.get(k).name,[Math.round(p.x),Math.round(p.cy)]]))"
LIBERI = "(()=>{const A=[...pos].filter(([k])=>isBox(N.get(k))).map(([k])=>outer(k));return A.every((p,i)=>A.every((q,j)=>i===j||p.x>=q.r||q.x>=p.r||p.t>=q.b||q.t>=p.b))})()"
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1600, height=900)); pg.on("pageerror", lambda e: (print("PAGEERR", e), dico("nessun errore nella pagina", False)))
    def attendi(n):
        pg.wait_for_function("([r,n])=>S.rev>=r&&S.nodes.filter(x=>isBox(x)&&x.snmp).length===n", arg=[a.rev, n], timeout=15000); pg.wait_for_timeout(500)
    def trascina(n, dx, dy):
        x, y = pg.evaluate("n=>{const p=pos.get([...N.values()].find(x=>x.name===n).id),r=document.querySelector('#map').getBoundingClientRect();return[r.left+view.x+(p.x+40)*view.k,r.top+view.y+(p.cy-p.h/2+10)*view.k]}", n)
        pg.mouse.move(x, y); pg.mouse.down(); [pg.mouse.move(x + dx * k / 8, y + dy * k / 8) for k in range(1, 9)]; pg.mouse.up(); pg.wait_for_timeout(500)
    def fermi(cosa, prima, tolti=()):
        ora = pg.evaluate(DOVE); mossi = {n: (v, ora.get(n)) for n, v in prima.items() if n not in tolti and (n not in ora or max(abs(v[0] - ora[n][0]), abs(v[1] - ora[n][1])) > 1)}
        dico(cosa + ": gli altri fermi", mossi, {}); dico("  nessuno sopra un altro", pg.evaluate(LIBERI)); return ora
    for con in (False, True):
        tag = " (con dispositivi)" if con else ""; senza = [n for n in TUTTI if n != "sw-uffici-p1"]; scansione(senza); a.offsets, a.anchor, a.root_choice = {}, {}, None; a.bump()
        pg.goto("http://127.0.0.1:%d" % srv.server_port); attendi(4); pg.click("#mvT") if pg.inner_text("#mvT").strip().endswith("−") else None
        pg.evaluate("v=>{setHosts(v);layout();draw();fit()}", con); auto = pg.evaluate(DOVE)
        trascina("sw-magazzino", 200, -250); trascina("sw-uffici-p2", 120, 160); prima = pg.evaluate(DOVE); dico("gli spostamenti ci sono" + tag, prima != auto)
        scansione(TUTTI); attendi(5); con5 = fermi("aggiunto uno switch" + tag, prima); pg.evaluate("fit()"); pg.screenshot(path=_base.TMP + "/ferme_%d.png" % con)
        pg.reload(); attendi(5); pg.evaluate("v=>{if(layout.full()!==v){setHosts(v);layout();draw()}}", con); fermi("  dopo aver ricaricato", con5)
        scansione(senza); attendi(4); fermi("tolto" + tag, con5, ["sw-uffici-p1"]); scansione(TUTTI); attendi(5); fermi("rimesso: torna dov'era" + tag, con5)
        i = next(k for k, n in a.nodes.items() if n["name"] == "sw-produzione"); a.command("root", dict(id=i)); attendi(5); fermi("cambiata la radice" + tag, con5)
        # la rete cambia mentre la pagina e' chiusa, poi si riapre il programma
        pg.goto("about:blank"); scansione(senza); a.path = f + ".json"; type(a).__mro__[1].save(a); a.anchor, a.offsets = {}, {}; a.load(); a.path = None; pg.goto("http://127.0.0.1:%d" % srv.server_port); attendi(4); pg.evaluate("v=>{if(layout.full()!==v){setHosts(v);layout();draw()}}", con); fermi("cambiata a pagina chiusa" + tag, con5, ["sw-uffici-p1"])
        r = a.rev; pg.wait_for_timeout(3500); dico("a riposo non continua a salvare", a.rev - r, 0)
        pg.click("#tidy"); pg.wait_for_timeout(500); dico("Riordina azzera tutto", (a.offsets, a.anchor), ({}, {}))
    b.close()
print("tutto giusto" if ok else "SBAGLIATO"); sys.exit(not ok)
