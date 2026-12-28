"""Impostazioni: piu' reti e piu' community, una per riga. Switch in due reti con community diverse, tutti trovati."""
import _base
import tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright


class Rete(m.DemoNet):
    """Ogni switch risponde solo alla sua community."""
    chi = {"192.168.10.2": "public", "192.168.10.3": "uffici ro", "192.168.10.4": "uffici ro", "192.168.10.5": "terza", "192.168.10.6": "terza"}

    def probe(s, ip, c, *a):
        return s.chi.get(ip) == c and m.DemoNet.probe(s, ip, "public", *a)

    def walk(s, ip, c, base, limit=60000):
        return m.DemoNet.walk(s, ip, "public" if s.chi.get(ip) == c else "no", base, limit)

    def get(s, ip, c, oid):
        return m.DemoNet.get(s, ip, "public" if s.chi.get(ip) == c else "no", oid)


f = tempfile.mktemp(); a = m.App(f); a.demo = Rete(); ok = True
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()


def dico(cosa, vero):
    global ok
    ok &= bool(vero); print("ok " if vero else "NO ", cosa)


with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1280, height=900)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_timeout(1000)
    righe = lambda box: pg.locator(box + " input").evaluate_all("l=>l.map(i=>i.value)")
    piu = lambda box: pg.locator(box + " button", has_text="+").click()
    pg.click("#bSet"); dico("una riga sola, senza il tasto per toglierla", len(righe("#mComm")) == 1 and pg.locator("#mComm button").count() == 1)
    pg.fill("#s1", "192.168.10.1-3"); piu("#mRanges"); dico("il cursore va sulla riga nuova", pg.evaluate("document.activeElement.id") == "s1_1")
    pg.keyboard.type("192.168.10.4/31"); piu("#mRanges"); pg.keyboard.type("192.168.10.6"); piu("#mRanges")      # l'ultima resta vuota
    pg.fill("#s2", "public"); piu("#mComm"); pg.keyboard.type("sbagliata"); piu("#mComm"); pg.keyboard.type("uffici ro"); piu("#mComm"); pg.keyboard.type("terza")
    pg.screenshot(path=_base.TMP + "/piu_reti.png")
    pg.locator("#mComm button[title=Togli]").nth(1).click(); dico("tolta solo la riga giusta", righe("#mComm") == ["public", "uffici ro", "terza"])
    pg.click("#sGo"); pg.wait_for_function("S.found&&S.found.length&&!S.scan.running", timeout=30000)
    dico("salvate: " + a.settings["ranges"] + " | " + a.settings["communities"],
         a.settings["ranges"] == "192.168.10.1-3, 192.168.10.4/31, 192.168.10.6" and a.settings["communities"] == "public, uffici ro, terza")
    trovati = {x["ip"]: x["comm"] for x in a.found}; dico("ogni switch con la sua community: %s" % trovati, trovati == Rete.chi)
    pg.wait_for_timeout(300); pg.is_visible("#dPick") or pg.click("#bPick"); pg.click("#pGo"); pg.wait_for_function("S.nodes.length>0&&!S.scan.running", timeout=30000)
    dico("mappa con tutti e 5 gli switch", sum(n["type"] == "switch" and n["snmp"] for n in a.nodes.values()) == 5)
    pg.click("#bSet"); dico("riaperte, una riga per valore", righe("#mRanges") == ["192.168.10.1-3", "192.168.10.4/31", "192.168.10.6"])
    pg.fill("#s1", "192.168.10.0/99"); pg.click("#sOk"); pg.wait_for_timeout(400)
    dico("rete sbagliata: " + pg.inner_text("#sErr"), "192.168.10.0/99" in pg.inner_text("#sErr") and pg.is_visible("#dlg"))
    pg.fill("#s1", "10.0.0.0/30, 10.0.1.5 - 9"); pg.click("#sOk"); pg.wait_for_timeout(400)
    dico("anche piu' valori incollati in una riga", a.settings["ranges"] == "10.0.0.0/30, 10.0.1.5-9, 192.168.10.4/31, 192.168.10.6")
    b.close()
print("tutto giusto" if ok else "SBAGLIATO")
