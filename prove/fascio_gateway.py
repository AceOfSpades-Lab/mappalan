"""Cavi del gateway: in fascio, vicini fra loro ai due capi, con la porta scritta accanto allo switch, dove si aprono e si
richiudono. Il riquadro del gateway e' alto come uno switch. I cavi non si sovrappongono e non passano sotto uno switch, dovunque si spostino gateway e switch."""
import _base
import random, tempfile, threading
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
ok = True


def dico(cosa, avuto, atteso):
    global ok
    ok &= avuto == atteso; print("ok " if avuto == atteso else "NO ", cosa, avuto if avuto == atteso else (avuto, "atteso", atteso))


def rete(attive=12, riserva=12, altri=8, secondo=0):
    """Uno stack inventato con gateway e gateway in stand-by, altri switch intorno e qualche porta bloccata."""
    nodi, legami = {}, []
    porta = lambda i, nome, acceso=1: dict(i=i, name=nome, descr="", alias="", type=6, speed=10**9, oper=acceso, admin=1, pvid=1, lag=None, logical=False, stp=5, bp=i, sp=None, stpv=None, untag="", tag="", heard="", quiet=False)

    def nodo(i, tipo, nome, ip, porte=(), **k):
        nodi[i] = dict(dict(id=i, type=tipo, name=nome, ip=ip, ips=[ip] if ip else [], macs=["02:00:00:00:00:%02x" % len(nodi)], descr="", location="", snmp=tipo == "switch", community="x", vlans={}, vlancfg=False, hw=None, inside=True, first=1, last=1, ports=list(porte), vendor=""), **k)
    nodo("core", "switch", "sw-core", "10.0.0.1", [porta(u * 100 + n, "%d/%d" % (u, n), n % 3 > 0) for u in (1, 2, 3) for n in range(1, 49)])
    for k in range(altri):
        i = "s%d" % k; nodo(i, "switch", "sw-reparto-%d" % (k + 1), "10.0.0.%d" % (k + 2), [porta(n, "Gi1/0/%d" % n) for n in range(1, 25)])
        su = "core" if k < 5 else "s%d" % (k - 5); legami.append(dict(a=su, ap=140 + k if su == "core" else 20, b=i, bp=24, via="mac", approx=False))
    if altri > 5:
        nodi["s5"]["ports"][22].update(stp=2, peer=dict(mac="", id="s1", port=22, bp=1, vendor=""))
    nodo("gw", "router", "Gateway", "10.0.0.254", gateway=True)
    if riserva: nodo("gw2", "router", "Gateway in stand-by", "", gateway=True, standby=True, maybe=[])
    for k in range(attive):
        legami.append(dict(a="core", ap=315 + k, b="gw", bp=None, via="mac", approx=False, gw=True))
    for k in range(riserva):
        legami.append(dict(a="core", ap=115 + k, b="gw2", bp=None, via="mac", approx=False, gw=True, **(dict(guess=True) if k > 4 else {})))
    for k in range(secondo):
        legami.append(dict(a="s0", ap=1 + k, b="gw", bp=None, via="mac", approx=False, gw=True))
    return nodi, legami


JS = r"""()=>{const W=findRoutes(),box=[...pos].filter(([k])=>isBox(N.get(k))).map(([k,p])=>[p.x+1,p.cy-p.h/2+1,p.x+p.w-1,p.cy+p.h/2-1]),C=[],r={sotto:0,sopra:0,storte:0,ripieghi:W.filter(w=>w.soft).length};
 for(const w of W){const s=[];for(let k=1;k<w.pts.length;k++){const[p,q]=[w.pts[k-1],w.pts[k]];if(p[0]!==q[0]&&p[1]!==q[1])r.storte++;const z=[Math.min(p[0],q[0]),Math.min(p[1],q[1]),Math.max(p[0],q[0]),Math.max(p[1],q[1])];s.push(z);if(box.some(b=>z[2]>b[0]&&z[0]<b[2]&&z[3]>b[1]&&z[1]<b[3]))r.sotto++}C.push(s)}
 for(let i=0;i<C.length;i++)for(let j=0;j<i;j++)for(const a of C[i])for(const b of C[j]){const h=a[1]===a[3]&&b[1]===b[3],v=a[0]===a[2]&&b[0]===b[2];if(h&&Math.abs(a[1]-b[1])<4&&Math.min(a[2],b[2])-Math.max(a[0],b[0])>1||v&&Math.abs(a[0]-b[0])<4&&Math.min(a[3],b[3])-Math.max(a[1],b[1])>1)r.sopra++}
 return r}"""
FASCIO = r"""()=>{const W=findRoutes().filter(w=>w.l.gw),T=W.filter(w=>w.tag),g=new Map;for(const w of T){const sw=w.a===w.tag.sw?w.s:w.t,gw=w.a===w.tag.sw?w.t:w.s,k=w.tag.sw+(w.a===w.tag.sw?w.b:w.a);(g.get(k)||g.set(k,[]).get(k)).push([sw,gw,w.tag])}
 let largo=0,lontane=0,vicino=0;for(const L of g.values())for(const c of[0,1]){const xs=L.map(q=>q[c].x),ys=L.map(q=>q[c].y);largo=Math.max(largo,(Math.max(...xs)-Math.min(...xs)+Math.max(...ys)-Math.min(...ys))/Math.max(1,L.length-1));}
 /* ogni scritta sta appena sopra il suo cavo */
 for(const w of T){const t=w.tag;if(!w.pts.some((p,k)=>k&&p[1]===w.pts[k-1][1]&&Math.abs(p[1]-t.y-4)<1&&Math.min(p[0],w.pts[k-1][0])<=t.x&&Math.max(p[0],w.pts[k-1][0])>=t.x+t.w))lontane++;
  const o=outer(t.sw);vicino=Math.max(vicino,Math.min(Math.abs(t.x-o.r),Math.abs(t.x+t.w-o.x)))}
 const q=[...document.querySelectorAll('[data-gate-label]')].map(e=>e.getBBox());let coperte=0;q.forEach((a,i)=>q.forEach((b,j)=>{if(j<i&&a.x<b.x+b.width&&b.x<a.x+a.width&&a.y+3<b.y+b.height-3&&b.y+3<a.y+a.height-3)coperte++}));
 return{cavi:W.length,fascio:T.length,scritte:q.length,passo:Math.round(largo*10)/10,lontane,coperte,vicino:Math.round(vicino),alto:Math.max(...S.nodes.filter(isGate).map(n=>pos.get(n.id).h))}}"""
BENE = dict(sotto=0, sopra=0, storte=0, ripieghi=0)
a = m.App(tempfile.mktemp()); a.demo = m.DemoNet(); a.settings["ranges"] = "10.0.0.0/24"
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1500, height=950), device_scale_factor=1.3, color_scheme="light"); pg.on("pageerror", lambda e: dico("errore nella pagina", str(e), ""))

    def carica(*x, off={}, radice="core"):
        if pg.url != "about:blank": pg.evaluate("held=null")
        a.nodes, a.links = rete(*x); a.offsets, a.anchor, a.root_choice = dict(off), {}, radice; a.bump()
        if pg.url == "about:blank": pg.goto("http://127.0.0.1:%d" % srv.server_port)
        pg.wait_for_function("r=>typeof S!=='undefined'&&S.rev>=r&&S.nodes.length>0", arg=a.rev, timeout=9000)
        pg.evaluate("o=>{document.querySelectorAll('dialog[open]').forEach(d=>d.close());held=null;S.anchor={};S.offsets=o;setHosts(false);layout();draw();fit()}", off); pg.wait_for_timeout(120)
        if off:                                          # si sono spostati davvero
            q = pg.evaluate("Object.fromEntries([...pos].map(([k,p])=>[k,[p.x,p.cy]]))")
            for k, v in off.items():
                if max(abs(q[k][0] - casa[k][0] - v[0]), abs(q[k][1] - casa[k][1] - v[1])) > 2: dico("spostato " + k, q[k], [casa[k][0] + v[0], casa[k][1] + v[1]])

    def misura(cosa, n):
        dico(cosa, pg.evaluate(JS), BENE); f = pg.evaluate(FASCIO); dico("  fascio", (f["cavi"], f["fascio"], f["scritte"], f["passo"] <= 5.1, f["lontane"], f["coperte"], f["alto"]), (n, n, n, True, 0, 0, 46))

    def foto(n): pg.evaluate("fit()"); pg.wait_for_timeout(150); pg.screenshot(path=_base.TMP + "/fascio_%s.png" % n)
    for x in ((12, 12), (12, 5), (4, 2), (1, 0), (3, 0, 8, 2), (12, 12, 0)):
        carica(*x); misura("%s: mappa iniziale" % (x,), x[0] + x[1] + (x[3] if len(x) > 3 else 0)); foto("_".join(map(str, x)))
    # come nella mappa di un cliente: i due gateway in alto a destra dello switch
    carica(12, 12); casa = pg.evaluate("Object.fromEntries([...pos].map(([k,p])=>[k,[p.x,p.cy]]))")
    metti = lambda k, x, y: [round(casa["core"][0] + x - casa[k][0]), round(casa["core"][1] + y - casa[k][1]), 0, 0]
    carica(12, 12, off={"gw": metti("gw", 620, -520), "gw2": metti("gw2", 400, -520)}); misura("gateway in alto a destra", 24); foto("alto")
    carica(12, 12, off={"gw": metti("gw", -260, 420), "gw2": metti("gw2", 100, 520)}); misura("gateway in basso", 24); foto("basso")
    # posizioni a caso, e trascinando davvero
    carica(12, 12); stretti = 0; r, male, tempi = random.Random(5), [], []
    for k in range(40):
        while True:                                      # posti liberi, come quando si trascinano a mano
            off = {"gw": metti("gw", r.randrange(-700, 1300), r.randrange(-700, 700)), "gw2": metti("gw2", r.randrange(-700, 1300), r.randrange(-700, 700))}
            if pg.evaluate("""([o,casa])=>{const B=[...pos].filter(([k])=>isBox(N.get(k))).map(([k,p])=>{const v=o[k]||[0,0];return[casa[k][0]+v[0],casa[k][1]+v[1]-p.h/2-(p.up||0),casa[k][0]+v[0]+p.w,casa[k][1]+v[1]+p.h/2]});
              return B.every((a,i)=>B.every((b,j)=>i===j||a[0]>b[2]+20||b[0]>a[2]+20||a[1]>b[3]+20||b[1]>a[3]+20))}""", [off, casa]): break
        x, f = pg.evaluate("o=>{held=null;S.anchor={};S.offsets=o;layout();draw();return[(%s)(),(%s)()]}" % (JS, FASCIO), off)      # tutto in un colpo: senza aspettare il programma
        stretti += f["fascio"] < 24
        if x != BENE or f["scritte"] < 24 or f["coperte"] or f["passo"] > 5.1: male.append((k, x, f)); foto("male%d" % k)
        tempi.append(pg.evaluate("(()=>{const t=performance.now();routeKey='';findRoutes();return Math.round(performance.now()-t)})()"))
    dico("40 posizioni a caso", male, []); dico("  quasi sempre in fascio", stretti <= 4, True); print("  senza posto per il fascio:", stretti); print("ms per calcolare i percorsi: medio %d, massimo %d" % (sum(tempi) / len(tempi), max(tempi)))
    carica(12, 12); q = pg.locator('#view [data-id="gw"]').bounding_box(); x, y = q["x"] + 40, q["y"] + 9; pg.mouse.move(x, y); pg.mouse.down(); corso = []
    for k in range(1, 13):
        pg.mouse.move(x + 40 * k, y - 18 * k); pg.wait_for_timeout(40); corso.append(pg.evaluate("findRoutes().filter(w=>w.l.gw).every(w=>w.pts.length>1)"))
    pg.mouse.up(); pg.wait_for_timeout(900); dico("trascinato", all(corso), True); misura("  dopo", 24); b.close()
print("tutto giusto" if ok else "SBAGLIATO")
