"""Tutte le linee della mappa hanno solo tratti orizzontali e verticali; gialle e blu non passano sotto uno switch."""
import _base
import sys, tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
a = m.App(tempfile.mktemp()); d = m.DemoNet(); a.demo = d
a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); a.start_scan()
while a.scan["running"]:
    time.sleep(.05)
ids = {n["name"]: i for i, n in a.nodes.items()}
for x, p, y, q in (("sw-uffici-p2", 120, "sw-produzione", 112), ("sw-core", 140, "sw-magazzino", 112), ("sw-uffici-p1", 130, "sw-produzione", 113),
                   ("sw-uffici-p1", 131, "sw-uffici-p2", 121)):
    a.links.append(dict(a=ids[x], ap=p, b=ids[y], bp=q, via="mac", approx=False, second=True))
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
JS = """()=>{const box=[...pos].filter(([k])=>isBox(N.get(k))).flatMap(([k,p])=>[[p.x+1,p.cy-p.h/2+1,p.x+p.w-1,p.cy+p.h/2+tagH(p)-1],...(p.b?[[p.x+1,p.cy-p.h/2-p.up+1,p.x+p.b.w-1,p.cy]]:[])]);let n=0,bad=0,under=0;
 for(const e of document.querySelectorAll('#view path[data-extra],#view path[data-stp],#view path[stroke-width][fill=none]:not([transform])')){n++;const d=e.getAttribute('d');if(/[CQSTAcqsta]/.test(d)){bad++;continue}
  let x=0,y=0;const P=[];for(const[,c,v]of d.matchAll(/([MLHVhv])([^MLHVhv]*)/g)){const u=v.trim().split(/[ ,]+/).map(Number);if(c==='M'||c==='L')[x,y]=u;else if(c==='H')x=u[0];else if(c==='V')y=u[0];else if(c==='h')x+=u[0];else y+=u[0];P.push([x,y])}
  for(let k=1;k<P.length;k++){const[p,q]=[P[k-1],P[k]];if(p[0]!==q[0]&&p[1]!==q[1])bad++;
   if((e.dataset.extra||e.dataset.stp&&!e.dataset.self)&&box.some(b=>Math.max(p[0],q[0])>b[0]&&Math.min(p[0],q[0])<b[2]&&Math.max(p[1],q[1])>b[1]+3&&Math.min(p[1],q[1])<b[3]-3))under++}}
 return[n,document.querySelectorAll('#view [data-extra]').length,document.querySelectorAll('#view [data-stp]').length,bad,under]}"""
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1500, height=850)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_timeout(1500); tot = [0, 0]
    for k in range(2):                                # con e senza dispositivi
        pg.evaluate("fit()"); pg.wait_for_timeout(300); n, blu, gialle, bad, under = pg.evaluate(JS); tot[0] += bad; tot[1] += under
        print("linee", n, "| blu", blu, "| gialle", gialle); assert blu == 4 and gialle >= 2
        pg.screenshot(path=_base.TMP + "/linee%d.png" % k); pg.click("#tHost"); pg.wait_for_timeout(300)
    b.close()
print("storte: %d | sotto gli switch: %d" % tuple(tot))
