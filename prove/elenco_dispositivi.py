"""Il + di uno switch apre un riquadro sopra la mappa con l'elenco dei suoi dispositivi: la mappa non si muove."""
import _base
import subprocess, sys, shutil, os
from playwright.sync_api import sync_playwright
D = _base.TMP + "/elenco"; shutil.rmtree(D, 1); os.makedirs(D); male = 0
def dico(cosa, ok, extra=""):
    global male
    male += not ok; print("ok " if ok else "NO ", cosa, extra)
srv = subprocess.Popen([sys.executable, _base.RETE_DEMO, "--no-browser", "--dati", D + "/d.json", "--port", "8131"], stdout=subprocess.PIPE, text=True); U = srv.stdout.readline().split("su ")[1].split()[0]
try:
    with sync_playwright() as p:
        b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1360, height=800), device_scale_factor=1.5, color_scheme="light")
        err = []; pg.on("pageerror", lambda e: err.append(str(e)))
        pg.goto(U); pg.wait_for_function("S.found&&S.found.length&&!S.scan.running"); pg.wait_for_timeout(500)
        pg.is_visible("#dPick") or pg.click("#bPick"); pg.click("#pGo"); pg.wait_for_function("S.nodes.length>0&&!S.scan.running"); pg.wait_for_timeout(6000)
        idd = lambda n: pg.evaluate("n=>S.nodes.find(x=>x.name===n).id", n)
        piu = lambda n: pg.locator('[data-fold="%s"]' % idd(n)).click()
        mappa = lambda: pg.evaluate("JSON.stringify([[...pos].map(([k,p])=>[k,p.x,p.cy]),view])")
        attesi = lambda n: pg.evaluate("i=>{const o=[],f=k=>(kids.get(k)||[]).forEach(j=>{if(!pos.has(j)){o.push(j);f(j)}});f(i);return o.sort()}", idd(n))
        righe = lambda: pg.evaluate("[...document.querySelectorAll('#devs .dv[data-dev]')].map(e=>e.dataset.dev).sort()")
        dentro = lambda: pg.evaluate("(()=>{const a=document.querySelector('#devs').getBoundingClientRect(),s=document.querySelector('#stage').getBoundingClientRect();return a.left>=s.left&&a.right<=s.right&&a.top>=s.top&&a.bottom<=s.bottom})()")
        dico("all'avvio solo gli switch", pg.get_attribute("#tHost", "aria-pressed") == "false"); prima = mappa()
        for n in ("sw-core", "sw-uffici-p1", "sw-uffici-p2", "sw-magazzino", "sw-produzione"):
            if not pg.locator('[data-fold="%s"]' % idd(n)).count(): continue
            piu(n); pg.wait_for_timeout(150)
            dico(n + ": tutti i dispositivi nell'elenco", righe() == attesi(n) and len(righe()) > 0, len(righe()))
            dico("  mappa ferma, riquadro nella finestra", mappa() == prima and dentro())
            pg.screenshot(path=_base.TMP + "/elenco_%s.png" % n)
            piu(n); dico("  il - lo chiude", pg.is_hidden("#devs"))
        dico("sfondo bianco", (piu("sw-uffici-p1"), pg.evaluate("getComputedStyle(document.querySelector('#devs')).backgroundColor"))[1] == "rgb(255, 255, 255)")
        sopra = pg.evaluate("(()=>{const r=document.querySelector('#devs').getBoundingClientRect();for(let x=r.left+5;x<r.right-5;x+=20)for(let y=r.top+5;y<r.bottom-5;y+=20)if(!document.elementFromPoint(x,y).closest('#devs,#moves,#tools'))return false;return true})()")
        dico("sta sopra agli switch", sopra)
        pg.locator("#devs .dv[data-dev]").nth(1).click(); k = pg.evaluate("sel")
        dico("clic su un dispositivo: dettagli, elenco aperto", k in righe() and pg.is_visible("#devs") and pg.evaluate("k=>document.querySelector('#det').textContent.includes(title(N.get(k)))", k))
        pg.wait_for_timeout(3500); dico("resta aperto quando arrivano dati nuovi", pg.is_visible("#devs"))
        if pg.is_visible("#devs .df"):
            nome = pg.evaluate("k=>title(N.get(k))", k); pg.fill("#devs .df", nome); dico("cerca nell'elenco", k in righe() and pg.evaluate("document.activeElement.className") == "df", len(righe()))
        pg.keyboard.press("Escape"); dico("Esc lo chiude", pg.is_hidden("#devs"))
        pg.evaluate("i=>pick(i,true)", idd("voip-reception")); pg.wait_for_timeout(200)
        dico("dalla ricerca: apre l'elenco giusto e lo evidenzia", pg.locator("#devs .dv[aria-current=true]").get_attribute("data-dev") == idd("voip-reception"))
        pg.click("#tHost"); dico("Host: tutti sulla mappa, riquadro chiuso", pg.is_hidden("#devs") and pg.evaluate("layout.full()"))
        # ricerca: il trovato ha un alone, il resto si schiarisce; se e' nascosto lo dice il suo switch
        alone = lambda: pg.evaluate("[...new Set([...document.querySelectorAll('#view [data-halo=hit]')].map(e=>N.get(e.closest('[data-id]').dataset.id).name))]")
        chiari = lambda: pg.evaluate("[...document.querySelectorAll('#view [data-id]')].filter(e=>!e.hasAttribute('opacity')).map(e=>N.get(e.dataset.id).name)")
        pg.evaluate("sel=null;fit()"); pg.fill("#q", "voip-reception"); pg.wait_for_timeout(200)
        dico("cerca, dispositivi sulla mappa: alone solo sul trovato", alone() == ["voip-reception"] and chiari() == ["voip-reception"], [alone(), chiari()]); pg.screenshot(path=_base.TMP + "/cerca_1.png")
        pg.fill("#q", ""); pg.click("#tHost"); pg.fill("#q", "pc-"); pg.wait_for_timeout(200); pg.evaluate("fit()"); pg.wait_for_timeout(200)
        n = pg.evaluate("hits.length"); v = pg.evaluate("[...document.querySelectorAll('#view [data-fold] text')].map(e=>parseInt((e.textContent.match(/^(\\d+) trovat/)||[0,0])[1])).reduce((a,b)=>a+b,0)")
        dico("cerca, dispositivi nascosti: gli switch dicono quanti", n > 2 and v == n, [n, v]); pg.screenshot(path=_base.TMP + "/cerca_2.png")
        pg.fill("#q", "voip-reception"); pg.press("#q", "Enter"); pg.wait_for_timeout(300)
        dico("Invio: riga gialla nell'elenco", pg.evaluate("[...document.querySelectorAll('#devs .hit')].map(e=>N.get(e.dataset.dev).name)") == ["voip-reception"] and pg.evaluate("getComputedStyle(document.querySelector('#devs .hit')).backgroundColor") == "rgb(255, 213, 0)"); pg.screenshot(path=_base.TMP + "/cerca_3.png")
        pg.click("#theme"); pg.wait_for_timeout(200); pg.screenshot(path=_base.TMP + "/cerca_4.png"); pg.click("#theme"); pg.keyboard.press("Escape")
        pg.fill("#q", ""); pg.wait_for_timeout(200); dico("campo vuoto: tutto come prima", not alone() and pg.locator("#view > [opacity], #view [data-id][opacity]").count() == 0)
        dico("nessun errore nella pagina", not err, err); b.close()
finally: srv.kill()
print("tutto giusto" if not male else "SBAGLIATE %d" % male)
