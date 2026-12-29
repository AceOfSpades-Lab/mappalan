"""Fra switch gestiti ogni cavo (grigio, giallo o blu) e' a se', segue lo switch spostato e cambia lato di attacco: squadrato, senza sovrapporsi ne' passare sotto uno
switch. Switch non gestiti e dispositivi restano sulla linea comune del loro switch e si muovono con lui."""
import _base
import random, sys, tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
ok = True
# controlla il disegno vero (i path della pagina), non i dati interni
JS = r"""()=>{const box=[...pos].filter(([k])=>isBox(N.get(k))).flatMap(([k,p])=>[[p.x+1,p.cy-p.h/2+1,p.x+p.w-1,p.cy+p.h/2+tagH(p)-1],...(p.b?[[p.x+1,p.cy-p.h/2-p.up+1,p.x+p.b.w-1,p.cy]]:[])]),C=[];let storte=0,sotto=0,sopra=0,tocca=0;
 for(const e of document.querySelectorAll('#view [data-cable]')){const d=e.getAttribute('d');if(/[^ML0-9.\s-]/.test(d))storte++;const P=[...d.matchAll(/[ML]\s*(-?[\d.]+)\s+(-?[\d.]+)/g)].map(q=>[+q[1],+q[2]]),s=[];
  for(let k=1;k<P.length;k++){const[p,q]=[P[k-1],P[k]];if(p[0]!==q[0]&&p[1]!==q[1])storte++;const r=[Math.min(p[0],q[0]),Math.min(p[1],q[1]),Math.max(p[0],q[0]),Math.max(p[1],q[1])];s.push(r);if(box.some(b=>r[2]>b[0]&&r[0]<b[2]&&r[3]>b[1]+2&&r[1]<b[3]-2))sotto++}C.push(s)}
 for(let i=0;i<C.length;i++)for(let j=0;j<i;j++)for(const a of C[i])for(const b of C[j]){const h=a[1]===a[3]&&b[1]===b[3],v=a[0]===a[2]&&b[0]===b[2];
   if(h&&Math.abs(a[1]-b[1])<5&&Math.min(a[2],b[2])-Math.max(a[0],b[0])>1||v&&Math.abs(a[0]-b[0])<5&&Math.min(a[3],b[3])-Math.max(a[1],b[1])>1)sopra++}
 return{cavi:C.length,figli:[...pos.keys()].filter(cable).length,gestiti:[...pos.keys()].filter(k=>parent.has(k)&&isBox(N.get(k))&&isBox(N.get(parent.get(k).id))).every(cable),altri:[...pos.keys()].filter(k=>!isBox(N.get(k))&&cable(k)).length,
  comuni:document.querySelectorAll('#view path[stroke-width][fill=none]:not([transform]):not([data-cable]):not([data-self])').length===[...pos.keys()].filter(k=>pos.has(parent.get(k)?.id)&&!cable(k)).length,storte,sotto,sopra,ripieghi:routeMemo.filter(r=>r.soft).length}}"""


def dico(cosa, avuto, atteso):
    global ok
    ok &= avuto == atteso; print("ok " if avuto == atteso else "NO ", cosa, avuto if avuto != atteso or len(str(avuto)) < 90 else "")


def rete(n, seme):
    """Rete inventata di n switch, con qualche dispositivo ciascuno."""
    r = random.Random(seme); nodi, legami = {}, []; usate = {}
    porta = lambda i: usate.__setitem__(i, usate.get(i, 0) + 1) or usate[i]
    for k in range(n):
        i = "02:00:00:00:%02x:%02x" % (k // 256, k % 256)
        nodi[i] = dict(id=i, type="switch", name="switch-%02d" % k, ip="10.0.0.%d" % (k + 1), ips=["10.0.0.%d" % (k + 1)], macs=[i], descr="", location="", snmp=True, community="x", vlans={}, vlancfg=False, hw=None, inside=True, first=1, last=1,
                       ports=[dict(i=p, name="Gi1/0/%d" % p, descr="", alias="", type=6, speed=10**9, oper=1, admin=1, pvid=1, lag=None, logical=False, stp=5, bp=p, sp=None, stpv=None, untag="", tag="", heard="") for p in range(1, r.choice((9, 25, 49)))])
        if k:
            sw = [x for x in nodi if nodi[x]["type"] == "switch" and x != i]; o = sw[r.choice((0, r.randrange(k), k - 1))]
            if r.random() < .2:                          # in mezzo c'e' uno switch non gestito
                u = "hub:%d" % k; nodi[u] = dict(id=u, type="hub", name="", ip="", ips=[], macs=[], descr="", location="", snmp=False, ports=[], first=1, last=1)
                legami.append(dict(a=o, ap=porta(o), b=u, bp=None, via="mac", approx=False)); o = u
            legami.append(dict(a=o, ap=None if o[:3] == "hub" else porta(o), b=i, bp=porta(i), via="mac", approx=False))
        for h in range(r.randrange(4)):
            j = "02:00:00:01:%02x:%02x" % (k, h); nodi[j] = dict(id=j, type="host", name="pc-%d-%d" % (k, h), ip="", ips=[], macs=[j], descr="", location="", snmp=False, ports=[], first=1, last=1); legami.append(dict(a=i, ap=porta(i), b=j, bp=None, via="mac", approx=False))
    sw = list(nodi)[:]; sw = [x for x in sw if nodi[x]["type"] == "switch"]
    for _ in range(n // 6):                              # qualche secondo cavo e qualche porta bloccata
        x, y = r.sample(sw, 2); legami.append(dict(a=x, ap=porta(x), b=y, bp=porta(y), via="mac", approx=False, second=True))
        x, y = r.sample(sw, 2); q = nodi[x]["ports"][-1 - r.randrange(2)]; q["stp"] = 2; q["peer"] = dict(mac=y, id=y, port=nodi[y]["ports"][-1]["i"], bp=1, vendor="")
    return nodi, legami


a = m.App(tempfile.mktemp()); d = m.DemoNet(); a.demo = d
a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); a.start_scan()
while a.scan["running"]:
    time.sleep(.05)
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
BENE = dict(storte=0, sotto=0, sopra=0, ripieghi=0)
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1600, height=900)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_function("S.nodes.length>0&&routeMemo.length>0"); pg.click("#mvT")

    def misura(cosa):
        r = pg.evaluate(JS); dico(cosa + ": cavi propri solo fra switch gestiti", (r["cavi"] >= r["figli"] > 0, r["gestiti"], r["altri"], r["comuni"]), (True, True, 0, True)); dico(cosa, {k: r[k] for k in BENE}, BENE); return r
    dove = lambda n: pg.evaluate("n=>{const i=[...N.values()].find(x=>x.name===n).id,p=pos.get(i),r=document.querySelector('#map').getBoundingClientRect();return [p.x,p.cy,r.left+view.x+(p.x+40)*view.k,r.top+view.y+(p.cy-p.h/2+10)*view.k]}", n)

    def trascina(n, dx, dy, passi=12, durante=None):
        x, y = dove(n)[2:]; pg.mouse.move(x, y); pg.mouse.down()
        for k in range(1, passi + 1):
            pg.mouse.move(x + dx * k / passi, y + dy * k / passi)
            if durante:
                pg.wait_for_timeout(30); durante()
        pg.mouse.up(); pg.wait_for_timeout(150)
    for con in (True, False):
        tag = "con dispositivi" if con else "solo switch"; pg.evaluate("v=>{setHosts(v);layout();draw();fit()}", con); misura("rete demo, " + tag)
        prima = {n: dove(n)[:2] for n in d.sw}; corso = []; trascina("sw-magazzino", 260, -330, durante=lambda: corso.append(pg.evaluate(JS)))
        # passando sopra ad altri dispositivi non sempre c'e' un corridoio: conta al rilascio
        dico("  durante lo spostamento", (all(c["storte"] == 0 and (con or c["sopra"] == 0) for c in corso), len(corso)), (True, 12)); dopo = {n: dove(n)[:2] for n in d.sw}
        dico("  si muove solo lui", [n for n in d.sw if abs(prima[n][0] - dopo[n][0]) + abs(prima[n][1] - dopo[n][1]) > 2], ["sw-magazzino"]); misura("  dopo lo spostamento")
        pg.screenshot(path=_base.TMP + "/connettori_%d.png" % con); pg.reload(); pg.wait_for_function("S.nodes.length>0&&routeMemo.length>0"); pg.evaluate("v=>{setHosts(v);layout();draw()}", con)
        dico("  resta dopo aver ricaricato", [abs(u - v) <= 1 for u, v in zip(dove("sw-magazzino"), dopo["sw-magazzino"])], [True, True])
        pg.evaluate("fit()"); x, y = dove("sw-core")[2:]; w = dove("sw-produzione"); trascina("sw-produzione", x - w[2] + 9, y - w[3] + 4)
        dico("  lasciato sopra un altro switch: si affianca", pg.evaluate("[...pos].filter(([k])=>isBox(N.get(k))).every(([k,p],i,A)=>A.every(([j,q])=>j===k||p.x>=q.x+q.w||q.x>=p.x+p.w||p.cy-p.h/2>=q.cy+q.h/2||q.cy-q.h/2>=p.cy+p.h/2))"), True); misura("  dopo")
        pg.click("#tidy"); pg.wait_for_timeout(400); dico("  Riordina", {n: [round(v) for v in dove(n)[:2]] for n in d.sw}, {n: [round(v) for v in prima[n]] for n in d.sw})
    # mappe vecchie: due soli numeri spostano tutto il ramo
    i = pg.evaluate("[...N.values()].find(x=>x.name==='sw-magazzino').id"); v = [dove(n)[:2] for n in ("sw-magazzino", "sw-produzione")]; pg.evaluate("held=null"); a.offsets, a.anchor = {i: [70, 40]}, {}; a.bump(); pg.wait_for_function("Object.keys(S.offsets).length===1", timeout=9000); pg.wait_for_timeout(100)
    w = [dove(n)[:2] for n in ("sw-magazzino", "sw-produzione")]; dico("mappe vecchie: il ramo resta dov'era", [[round(q[0] - r[0]), round(q[1] - r[1])] for q, r in zip(w, v)], [[70, 40]] * 2)
    a.command("offsets", dict(id=i, dx=10, dy=5)); dico("  e poi si sposta da solo", a.offsets[i], [10, 5, 70, 40])

    a.settings["ranges"] = "10.0.0.0/24"                    # i cavi blu si disegnano solo fra switch negli indirizzi scelti
    # due switch con un cavo grigio, uno giallo e uno blu: tutti si attaccano dal lato dell'altro switch, mai da quello opposto
    a.nodes, a.links = rete(2, 3); a.nodes = {i: n for i, n in a.nodes.items() if n["type"] == "switch"}; u, v = list(a.nodes); a.links = [dict(a=u, ap=1, b=v, bp=1, via="mac", approx=False), dict(a=u, ap=2, b=v, bp=2, via="mac", approx=False, second=True)]
    a.nodes[v]["ports"][3].update(stp=2, peer=dict(mac=u, id=u, port=4, bp=1, vendor="")); a.root_choice = u
    LATI = "(([u,v])=>routeMemo.map(w=>{const f=(id,s)=>{const o=outer(id);return s.x===o.r?'destra':s.x===o.x?'sinistra':s.y<pos.get(id).cy?'sopra':'sotto'},r=w.a===u;return[w.kind,f(u,r?w.s:w.t),f(v,r?w.t:w.s)]}).sort())"
    opposto = dict(destra="sinistra", sinistra="destra", sopra="sotto", sotto="sopra"); usati = {}
    for lato, off in dict(destra=[200, 0, 0, 0], sinistra=[-1250, 0, 0, 0], sopra=[-330, -500, 0, 0], sotto=[-330, 500, 0, 0]).items():
        pg.evaluate("held=null"); a.offsets, a.anchor = {v: off}, {}; a.bump(); pg.wait_for_function("([v,o])=>S.nodes.length===2&&JSON.stringify(S.offsets[v])===JSON.stringify(o)", arg=[v, off], timeout=9000); pg.evaluate("fit()"); pg.wait_for_timeout(100)
        r = pg.evaluate(LATI, [u, v]); dico("altro switch a " + lato, [k for k, x, y in r if x == opposto[lato] or y == lato], []); dico("  cavi", [k for k, _, _ in r], ["side", "stp", "tree"]); misura("  disegno")
        for k, x, _ in r:
            usati.setdefault(k, set()).add(x)
        dico("  porte scritte ai due capi di gialli e blu", pg.evaluate("[document.querySelectorAll('[data-stp-label]').length,document.querySelectorAll('[data-side-label]').length]"), [2, 2]); pg.screenshot(path=_base.TMP + "/lati_%s.png" % lato)
    dico("tutti cambiano lato", {k: len(x) >= 3 for k, x in usati.items()}, dict(side=True, stp=True, tree=True))

    lenti = []
    for n, seme in ((8, 1), (15, 2), (15, 3), (30, 4), (30, 5), (30, 6), (60, 7)):
        a.nodes, a.links = rete(n, seme); a.offsets, a.anchor, a.root_choice = {}, {}, None; a.bump(); pg.wait_for_function("([r,n])=>S.rev>=r&&S.nodes.filter(isBox).length===n", arg=[a.rev, n], timeout=9000); pg.evaluate("setHosts(false);layout();draw();fit()"); misura("%d switch" % n)
        r = random.Random(seme); mossi = r.sample(["switch-%02d" % k for k in range(n)], 4)
        for q in mossi:
            trascina(q, r.randrange(-300, 300), r.randrange(-200, 200), 6)
        misura("  dopo 4 spostamenti"); lenti.append((n, pg.evaluate("(()=>{const i=[...pos.keys()].find(cable);dragging=i;let t=performance.now();for(let k=0;k<5;k++){carry(i,3,3);findRoutes()}t=(performance.now()-t)/5;dragging=false;layout();draw();return Math.round(t)})()"), pg.evaluate("(()=>{const t=performance.now();for(let k=0;k<3;k++){routeKey='';findRoutes()}return Math.round((performance.now()-t)/3)})()")))
        pg.evaluate("fit()"); pg.screenshot(path=_base.TMP + "/connettori_%dsw_%d.png" % (n, seme))
    print("tempo di calcolo (switch, ms mentre si trascina, ms al rilascio):", lenti); b.close()
print("tutto giusto" if ok else "SBAGLIATO")
