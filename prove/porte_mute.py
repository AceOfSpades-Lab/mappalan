"""Porte accese dove lo switch non vede nessun MAC: stanno nell'elenco del +, e il + c'e' anche se lo switch ha solo quelle."""
import _base
import tempfile, threading
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright

rete = m.DemoNet(); male = 0
ip1 = rete.sw["sw-uffici-p1"][0]
for p in (5, 34): rete.mibs[ip1][m.IFT + (8, p + 100)] = 1                                   # cavo collegato, nessuno che trasmette
rete.mibs[ip1][m.IFX + (18, 105)] = b"sala riunioni"
zitti = {tuple(bytes.fromhex(rete.mac(b).replace(":", ""))): p for p, b in rete.adj["sw-produzione"] if b not in rete.sw}
for mib in rete.mibs.values():                                                               # i dispositivi di sw-produzione tacciono tutti
    for k in [k for k in mib if k[:-7] in (m.QBRIDGE + (2, 2, 1, 2), m.QBRIDGE + (2, 2, 1, 3)) and k[-6:] in zitti]: del mib[k]
a = m.App(tempfile.mktemp()); a.demo = rete; a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in rete.sw.values()]); a.start_scan()
while a.scan["running"]: threading.Event().wait(.1)
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()


def dico(cosa, avuto, atteso=True):
    global male
    male += avuto != atteso; print("ok " if avuto == atteso else "NO ", cosa, avuto)


with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1360, height=800), device_scale_factor=1.5, color_scheme="light")
    err = []; pg.on("pageerror", lambda e: err.append(str(e)))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_function("typeof S!=='undefined'&&S.nodes.length>0"); pg.wait_for_timeout(500)
    if pg.get_attribute("#tHost", "aria-pressed") == "true": pg.click("#tHost")
    idd = lambda n: pg.evaluate("n=>S.nodes.find(x=>x.name===n).id", n)
    fold = lambda n: pg.locator('[data-fold="%s"]' % idd(n)); testo = lambda n: fold(n).locator("text").text_content()
    mute = lambda: pg.locator("#devs .dv[data-mute] .dp").all_text_contents()
    n0 = pg.evaluate("i=>kids.get(i).length", idd("sw-uffici-p1")); dico("il numero del + conta anche le porte mute", testo("sw-uffici-p1"), "+%d" % (n0 + 2))
    fold("sw-uffici-p1").click(); dico("porte mute nell'elenco", mute(), ["Gi1/0/5", "Gi2/0/10"])
    righe = pg.evaluate("[...document.querySelectorAll('#devs .dv')].map(e=>e.querySelector('.dp').textContent).filter(Boolean)")
    dico("nell'ordine del frontale", righe == pg.evaluate("([i,l])=>[...l].sort((a,b)=>{const n=N.get(i),r=x=>portRank(n,n.ports.find(p=>short(p.name)===x).i);return r(a)-r(b)})", [idd("sw-uffici-p1"), righe]))
    dico("descrizione della porta", pg.locator("#devs .dv[data-mute] .ds").all_text_contents(), ["sala riunioni", "accesa"])
    cavi = lambda: pg.locator("#devs .dv.wire").evaluate_all("l=>l.map(e=>[...e.querySelectorAll('span')].map(x=>x.textContent).join('|'))")
    dico("cavi verso gli altri switch, anche bloccati", cavi(), ["Gi1/0/24|sw-core|porta A1", "Gi3/0/24|sw-uffici-p2|porta Gi1/0/47 · bloccato da STP"])
    accese = pg.evaluate("i=>{const n=N.get(i);return n.ports.filter(p=>operOf(i,p)===1).map(p=>short(p.name)).sort()}", idd("sw-uffici-p1"))
    dico("ogni porta accesa e' nell'elenco, una volta sola", sorted(righe) == accese, True)
    pg.screenshot(path=_base.TMP + "/porte_mute_1.png")
    pg.locator("#devs .dv[data-mute]").first.click(); dico("clic: VLAN della porta, sopra l'elenco", pg.is_visible("#pop") and pg.evaluate("(()=>{const r=document.querySelector('#pop').getBoundingClientRect();return !!document.elementFromPoint(r.x+20,r.y+20).closest('#pop')})()") and "Gi1/0/5" in pg.inner_text("#pop"))
    pg.keyboard.press("Escape"); dico("Esc chiude prima il popup", pg.is_hidden("#pop") and pg.is_visible("#devs")); pg.keyboard.press("Escape")
    n1 = len(zitti); dico("switch con sole porte mute: il + c'e'", testo("sw-produzione"), "+%d" % n1)
    fold("sw-produzione").click(); dico("  e apre l'elenco", len(mute()), n1); pg.screenshot(path=_base.TMP + "/porte_mute_2.png")
    dico("  nessun cavo fra switch fra le mute", pg.evaluate("S.nodes.filter(isSw).every(n=>silent(n.id).every(p=>!neighbours(n.id).some(z=>z.mine===p.i)))"))
    dico("  con il suo cavo", cavi(), ["port16|sw-magazzino|porta port23"])
    pg.locator("#devs .dv.wire").click(); dico("  clic sul cavo: dettagli dell'altro switch, elenco aperto", pg.evaluate("title(N.get(sel))") == "sw-magazzino" and pg.is_visible("#devs"))
    pg.keyboard.press("Escape"); fold("sw-core").click(); dico("gateway e tre switch", [r.split("|")[1] for r in cavi()], ["sw-uffici-p1", "sw-uffici-p2", "sw-magazzino", "Gateway"]); pg.screenshot(path=_base.TMP + "/porte_mute_3.png")
    pg.keyboard.press("Escape"); fold("sw-uffici-p2").click(); dico("porta bloccata vista dal suo switch", sorted(cavi()), ["Gi1/0/46|sw-magazzino|porta port20 · bloccato da STP", "Gi1/0/47|sw-uffici-p1|porta Gi3/0/24 · bloccato da STP", "Gi1/0/48|sw-core|porta B1"])
    pg.keyboard.press("Escape"); pg.click("#tHost"); dico("Host acceso: - per chi ha dispositivi, + per chi ha solo porte mute", [testo("sw-uffici-p1"), testo("sw-produzione")], ["−", "+%d" % n1])
    fold("sw-produzione").click(); dico("  il + apre l'elenco anche cosi'", len(mute()), n1)
    dico("nessun errore nella pagina", err, []); b.close()
print("tutto giusto" if not male else "SBAGLIATE %d" % male)
