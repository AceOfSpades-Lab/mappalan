"""Filmati GIF (e qualche immagine) del README, sempre sulla rete inventata. Serve anche: pip install pillow

Uso: python prove/filmati.py [primi_passi | sposta_switch | switch_e_porte | cambi_di_porta ...]"""
import _base
import base64, io, os, sys, tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
m.RealNet.local_ip = lambda self: "192.168.10.50"          # mai la rete vera di chi registra, nemmeno come valore proposto
from PIL import Image
from playwright.sync_api import sync_playwright
FUORI = _base.RADICE + "/immagini/"; W, HH, LARGO, FPS = 1280, 720, 1000, 10
CURSORE = """()=>{const c=document.createElement('div');c.innerHTML='<svg width="26" height="26" viewBox="0 0 24 24"><path d="M4 2l15 11-7 1 4 7-3 1-4-7-5 5z" fill="#fff" stroke="#000" stroke-width="1.5"/></svg>';
c.style.cssText='position:fixed;left:0;top:0;margin:0;padding:0;border:0;background:none;overflow:visible;pointer-events:none';c.popover='manual';document.body.append(c);c.showPopover();
const su=()=>{c.hidePopover();c.showPopover()};new MutationObserver(su).observe(document.body,{subtree:true,attributes:true,attributeFilter:['open']});
addEventListener('pointermove',e=>c.style.transform=`translate(${e.clientX-4}px,${e.clientY-2}px)`,true);
addEventListener('pointerdown',()=>{c.firstChild.firstChild.setAttribute('fill','#f2a52c');setTimeout(()=>c.firstChild.firstChild.setAttribute('fill','#fff'),350)},true)}"""


class App(m.App):
    """Salva il profilo su disco (in una cartella temporanea), ma in rete vede solo quella inventata."""
    finta, salva = m.DemoNet(), set()
    demo = property(lambda self: None if threading.current_thread() in self.salva else self.finta, lambda self, v: None)

    def save(self):
        self.salva.add(threading.current_thread())
        try: super().save()
        finally: self.salva.discard(threading.current_thread())


class Regista:
    def __init__(self, p, app):
        self.a, self.d = app, App.finta
        H = type("H", (m.Handler,), dict(app=app)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.b = p.chromium.launch(**_base.CHROME); self.pg = pg = self.b.new_page(viewport=dict(width=W, height=HH), color_scheme="light")
        pg.on("pageerror", lambda e: print("PAGEERR", e)); pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_timeout(1200)
        self.pos, self.f = [640, 640], []

    def gira(self):
        self.pg.evaluate(CURSORE); self.pg.mouse.move(*self.pos); self.cdp = self.pg.context.new_cdp_session(self.pg)
        def ecco(e):
            self.f.append((e["metadata"]["timestamp"], e["data"])); self.cdp.send("Page.screencastFrameAck", dict(sessionId=e["sessionId"]))
        self.cdp.on("Page.screencastFrame", ecco); self.cdp.send("Page.startScreencast", dict(format="png", everyNthFrame=1)); self.pausa(700)

    def pausa(self, ms):
        self.pg.wait_for_timeout(ms)
        if ms >= 700 and self.f: self.f.append((time.time(), base64.b64encode(self.pg.screenshot()).decode()))     # quadro fermo: sicuramente completo

    def foto(self, nome): self.pg.screenshot(path=FUORI + nome + ".png")

    def verso(self, x, y, passi=16, ms=22):
        x0, y0 = self.pos
        for k in range(1, passi + 1):
            t = k / passi; t = t * t * (3 - 2 * t); self.pg.mouse.move(x0 + (x - x0) * t, y0 + (y - y0) * t); self.pausa(ms)
        self.pos[:] = x, y

    def clic(self, loc, dx=.5, dy=.5, dopo=900):
        r = loc.bounding_box(); self.verso(r["x"] + r["width"] * dx, r["y"] + r["height"] * dy); self.pausa(200); self.pg.mouse.click(*self.pos); self.pausa(dopo)

    def switch(self, nome): return self.pg.locator('#view [data-id="%s"] > rect' % next(i for i, n in self.a.nodes.items() if n["name"] == nome)).first

    def trascina(self, nome, *punti):
        r = self.switch(nome).bounding_box(); q = r["x"] + r["width"] * .55, r["y"] + 10; self.verso(*q); self.pausa(150); self.pg.mouse.down()
        for dx, dy in punti: self.verso(q[0] + dx, q[1] + dy, 34, 28); self.pausa(200)
        self.pg.mouse.up(); self.pausa(1100)

    def scritta(self, t):
        self.pg.evaluate("t=>{const c=document.querySelector('#dida')||document.body.appendChild(Object.assign(document.createElement('div'),{id:'dida'}));c.style.cssText='position:fixed;left:24px;bottom:70px;z-index:97;background:#173a5e;color:#fff;font:600 19px system-ui;padding:9px 16px;border-radius:6px;pointer-events:none';c.textContent=t;c.hidden=!t}", t)

    def scrivi(self, loc, testo): self.clic(loc, dopo=150); self.pg.keyboard.press("Control+A"); self.pg.keyboard.type(testo, delay=45); self.pausa(400)

    def monta(self, nome):
        self.pg.mouse.move(self.pos[0] + 2, self.pos[1]); self.pausa(300); self.cdp.send("Page.stopScreencast"); self.pausa(200); self.b.close()
        self.f.sort(key=lambda x: x[0]); t0, fine = self.f[0][0], self.f[-1][0]; quadri, durate, k, prima = [], [], 0, None
        for n in range(int((fine - t0) * FPS) + 1):
            while k + 1 < len(self.f) and self.f[k + 1][0] - t0 <= n / FPS: k += 1
            if k == prima: durate[-1] += 1000 // FPS; continue
            prima = k; im = Image.open(io.BytesIO(base64.b64decode(self.f[k][1]))).convert("RGB"); quadri.append(im.resize((LARGO, round(im.height * LARGO / im.width)), Image.LANCZOS)); durate.append(1000 // FPS)
        durate[-1] += 1800
        # una tavolozza sola per tutto il filmato: niente sfarfallio e file piccolo
        campioni = quadri[::max(1, len(quadri) // 8)]; foglio = Image.new("RGB", (LARGO, campioni[0].height * len(campioni) + 200))
        for i, q in enumerate(campioni): foglio.paste(q, (0, i * q.height))
        for i, c in enumerate(("#1c8f58", "#cf3329", "#f2a52c", "#175fa8", "#1c262e", "#3fbf80")): foglio.paste(c, (i * 160, foglio.height - 200, i * 160 + 160, foglio.height))    # led e avvisi
        tav = foglio.quantize(256, method=Image.MEDIANCUT); quadri = [q.quantize(palette=tav, dither=Image.NONE) for q in quadri]
        f = FUORI + nome.replace("_", "-") + ".gif"; quadri[0].save(f, save_all=True, append_images=quadri[1:], duration=durate, loop=0, optimize=False, disposal=1)
        print("%s: %d fotogrammi, %.0f secondi, %.1f MB" % (nome, len(quadri), sum(durate) / 1000, os.path.getsize(f) / 1e6))


def nuova(pronta=True):
    a = App(tempfile.mkdtemp() + "/mappalan_dati.json", ask=True)
    if pronta:
        a.command("new", dict(name="Azienda Esempio")); a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in App.finta.sw.values()]); a.start_scan()
        while a.scan["running"]: time.sleep(.05)
        a.poll(); a.poll()
    return a


def solo_switch(r): r.pg.evaluate("setHosts(false);layout();draw()"); r.pg.click("#fit"); r.pausa(300)


def primi_passi(p):
    r = Regista(p, nuova(False)); pg = r.pg; r.gira()
    r.scrivi(pg.locator("#cName"), "Azienda Esempio"); r.clic(pg.locator("#cNew button")); r.a.settings.update(ranges="", communities="public"); r.a.bump(); r.pausa(1200)
    if not pg.evaluate("document.querySelector('#dlg').open"): r.clic(pg.locator("#eSet"))
    r.scrivi(pg.locator("#mRanges input").first, "192.168.10.0/24"); r.clic(pg.locator("#mRanges button", has_text="+").first, dopo=400); r.scrivi(pg.locator("#mRanges input").last, "192.168.20.10-50"); r.foto("impostazioni")
    r.clic(pg.locator("#sGo"), dopo=300); pg.wait_for_function("document.querySelector('#dPick').open&&!S.scan.running&&S.found.length>4", timeout=30000); r.pausa(1300)
    if pg.locator("#pList input:checked").count() < 5: r.clic(pg.locator("#pAll"))
    r.clic(pg.locator("#pGo"), dopo=200); pg.wait_for_function("S.nodes.length>30&&!S.scan.running", timeout=30000); r.a.poll(); r.pausa(3000); r.monta("primi_passi")


def sposta_switch(p):
    r = Regista(p, nuova()); r.pg.click("#mvT"); solo_switch(r); r.gira()
    r.trascina("sw-uffici-p2", (110, 150)); r.trascina("sw-magazzino", (170, -150)); r.trascina("sw-core", (40, 130)); r.clic(r.pg.locator("#tidy"), dopo=1800); r.monta("sposta_switch")


def switch_e_porte(p):
    r = Regista(p, nuova()); r.pg.click("#mvT"); solo_switch(r); r.gira(); s = r.switch("sw-uffici-p2")
    r.scritta("Primo clic: dettagli dello switch"); r.clic(s, .15, .12, 1900); r.scritta("Secondo clic: switch ingrandito"); r.clic(s, .15, .12, 2200)
    r.scritta("Clic su una porta: le sue VLAN"); r.clic(r.pg.locator("#big [data-port]").nth(8), dopo=2500); r.pg.keyboard.press("Escape"); r.pausa(500)
    r.scritta("Esc: torna la mappa"); r.pg.keyboard.press("Escape"); r.pausa(1500); r.monta("switch_e_porte")


def cambi_di_porta(p):
    a = nuova(); r = Regista(p, a); solo_switch(r); d = App.finta; mib = d.mibs[d.sw["sw-uffici-p2"][0]]
    pc = next(q for q, b in d.adj["sw-uffici-p2"] if b == "pc-tecnico1"); st = next(q for q, b in d.adj["sw-uffici-p2"] if b == "stampante-p2"); r.gira()
    def cavo(q, su, testo): r.scritta(testo); r.pausa(900); mib[m.IFT + (8, q + 100)] = 1 if su else 2; a.poll(); r.pausa(2900)
    cavo(pc, False, "Stacco il cavo di pc-tecnico1"); cavo(st, False, "Si spegne la stampante"); cavo(pc, True, "Riattacco pc-tecnico1"); r.scritta(""); r.pausa(200); r.foto("cambi-di-porta")
    r.clic(r.pg.locator("#mvL .linkish").first, dopo=1800); r.monta("cambi_di_porta")


TUTTI = [primi_passi, sposta_switch, switch_e_porte, cambi_di_porta]
if __name__ == "__main__":
    for f in TUTTI:
        if not sys.argv[1:] or f.__name__ in sys.argv[1:]:
            with sync_playwright() as p: f(p)
