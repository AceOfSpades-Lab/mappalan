"""Primo clic su uno switch: solo i dettagli. Secondo: si ingrandisce al centro con i nomi dentro le porte. Poi torna tutto come prima."""
import _base
import tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
a = m.App(tempfile.mktemp()); d = m.DemoNet(); a.demo = d
a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); a.start_scan()
while a.scan["running"]:
    time.sleep(.05)
a.poll()
nomi = {n["name"]: i for i, n in a.nodes.items()}
ids = [nomi[s] for s in d.sw]
# un MikroTik da 54 porte, con i nomi piu' lunghi
lunghi = ["ether%d" % i for i in range(1, 50)] + ["sfp-sfpplus%d" % i for i in range(1, 5)] + ["qsfpplus1-1", "qsfpplus2-1"]
nodo = next(n for n in a.nodes.values() if n["name"] == "sw-uffici-p2")
modello = nodo["ports"][0]; extra = [dict(modello, i=9000 + k, lag=None, bp=None, stp=None) for k in range(len(lunghi) - 48)]
nodo["ports"] = [p for p in nodo["ports"] if not p.get("logical")][:48] + extra
for p, nome in zip(nodo["ports"], lunghi):
    p.update(name=nome, alias="")
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
MISURE = """()=>{const s=document.querySelector('#big svg'),r=s.getBoundingClientRect(),q=document.querySelector('#stage').getBoundingClientRect(),n=N.get(big.id);let fuori=0,min=99;
 const nomi=[...s.querySelectorAll('[data-port]')].map(g=>{const b=g.querySelector('rect').getBoundingClientRect();for(const t of g.querySelectorAll('text')){const x=t.getBoundingClientRect();if(x.left<b.left-.5||x.right>b.right+.5||x.top<b.top-3||x.bottom>b.bottom+3)fuori++;min=Math.min(min,+t.getAttribute('font-size'))}
  return [...g.querySelectorAll('text')].map(t=>t.textContent).join('')});
 const attesi=physical(n).map(p=>short(p.name).replace(/\\s/g,''));
 return{fuori,min:+min.toFixed(1),porte:nomi.length,giusti:JSON.stringify([...nomi].sort())===JSON.stringify([...attesi].sort()),
  centro:Math.abs(r.left+r.right-q.left-q.right)<4,dentro:r.left>=q.left&&r.right<=q.right&&r.top>=q.top&&r.bottom<=q.bottom}}"""
STATO = "()=>JSON.stringify([view,sel,document.querySelector('#view').innerHTML,document.querySelector('#det').innerText])"
# si aspetta la fine dell'animazione, non un tempo fisso: con il PC carico puo' durare di piu'
APERTO = "()=>!document.querySelector('#big').hidden&&document.querySelector('#big').getAnimations({subtree:true}).every(a=>a.playState==='finished')"
CHIUSO = "()=>document.querySelector('#big').hidden"
ok = True
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME)
    for w, h in ((1500, 850), (1280, 720), (1920, 1000)):
        pg = b.new_page(viewport=dict(width=w, height=h)); pg.on("pageerror", lambda e: print("PAGEERR", e))
        pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_timeout(1200)
        pg.evaluate("clearTimeout(timer);load=async()=>{}")          # niente aggiornamenti: il confronto deve essere esatto
        clic = lambda i: pg.locator('#view [data-id="%s"] > rect' % i).first.click(position=dict(x=6, y=4))
        for i in ids:
            name = a.nodes[i]["name"]; clic(i); pg.wait_for_timeout(200)
            solo = pg.locator("#big").is_hidden() and pg.evaluate("sel") == i and name in pg.inner_text("#det")
            prima = pg.evaluate(STATO); clic(i); pg.wait_for_function(APERTO, timeout=5000)
            r = pg.evaluate(MISURE)
            if w == 1500:
                pg.screenshot(path=_base.TMP + "/grande_%s.png" % name)
            pg.locator("#big svg > text").first.click(); pg.wait_for_function(CHIUSO, timeout=5000)
            uguale = pg.evaluate(STATO) == prima and pg.locator("#big").is_hidden()
            print(w, name, r, "| primo clic solo dettagli:", solo, "| torna come prima:", uguale)
            ok &= solo and uguale and not r["fuori"] and r["giusti"] and r["centro"] and r["dentro"]
        clic(ids[1]); clic(ids[1]); pg.wait_for_function(APERTO, timeout=5000); pg.locator("#big [data-port]").nth(3).click(); vlan = pg.is_visible("#pop")
        pg.keyboard.press("Escape"); solo = not pg.is_visible("#pop") and pg.is_visible("#big")
        pg.keyboard.press("Escape"); pg.wait_for_function(CHIUSO, timeout=5000); chiuso = not pg.is_visible("#big")
        print("VLAN dalla porta:", vlan, "| Esc chiude prima il riquadro:", solo, "| poi lo switch:", chiuso); ok &= vlan and solo and chiuso
        pg.close()
    b.close()
print("tutto giusto" if ok else "SBAGLIATO")
