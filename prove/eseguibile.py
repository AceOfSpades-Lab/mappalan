"""Prova exe/MappaLAN.exe su switch finti in UDP: si avvia senza Python, tiene i dati nella cartella giusta, legge la rete, ritrova il profilo.
Va creato prima con "python crea_exe.py". Non fa parte di tutte.py."""
import _base
import os, re, shutil, subprocess, sys, time
from playwright.sync_api import sync_playwright

EXE = os.path.join(_base.RADICE, "exe", "MappaLAN.exe")
D = os.path.join(_base.TMP, "eseguibile"); shutil.rmtree(D, 1); os.makedirs(D)
bad = 0


def dico(che, vero, altro=""):
    global bad
    bad += not vero
    print("ok " if vero else "NO ", che, "" if vero else altro, flush=True)


# niente Python nel percorso, cartelle dell'utente separate: come su un PC dove non c'e' nulla
env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PYTHON")}
env.update(LOCALAPPDATA=D, PATH=os.path.join(os.environ["SystemRoot"], "System32"))


def avvia(*x):
    t = time.time()
    p = subprocess.Popen([EXE, "--no-browser", "--port", "8096", "--snmp-port", "1163", *x], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, encoding="utf-8", errors="replace", env=env, cwd=D)
    righe = []
    for r in p.stdout:
        righe.append(r.rstrip())
        if "attivo su" in r:
            break
    print("avvio in %.1f s" % (time.time() - t), flush=True)
    return p, re.search(r"http\S+", righe[-1]).group(0), righe


def ferma(p):  # l'exe e' fatto di due processi: si chiude solo quello avviato qui, con il figlio
    subprocess.run(["taskkill", "/T", "/F", "/PID", str(p.pid)], capture_output=True); p.wait()


ag = subprocess.Popen([sys.executable, "-c", """
import sys;sys.argv=['x'];import _base
import mappalan as c,rete_demo,time,socket,threading,bisect
rete_demo.prepara(c)
src=open(_base.QUI+'/agenti_snmp.py',encoding='utf-8').read();i=src.index('def agent(');j=src.index('for ip, mib in demo.mibs')
exec(src[i:j]);d=c.DemoNet()
for ip,mib in d.mibs.items():agent('127.0.10.'+ip.rsplit('.')[-1],mib,1163)
time.sleep(300)"""], env=dict(os.environ, PYTHONPATH=_base.QUI))
srv, url, righe = avvia()
print("\n".join("   | " + re.sub(r"k=\S+", "k=...", r) for r in righe))
try:
    with sync_playwright() as p:
        b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1440, height=850)); err = []
        pg.on("pageerror", lambda e: err.append(str(e)))
        pg.goto(url); pg.wait_for_timeout(1000)
        dico("chiede il profilo", pg.is_visible("#cNew"))
        pg.fill("#cName", "Azienda Esempio"); pg.keyboard.press("Enter"); pg.wait_for_timeout(1000)
        pg.evaluate("api('settings',{ranges:'127.0.10.1-30',communities:'public',interval:300})"); pg.wait_for_timeout(300)

        def scan():
            pg.click("#scan"); t = time.time(); pg.wait_for_timeout(500)
            while pg.evaluate("S.scan.running") and time.time() - t < 80:
                pg.wait_for_timeout(300)
        scan(); pg.wait_for_selector("#dPick[open]", timeout=8000)
        n = pg.locator("#pList .pickrow").count(); dico("trova gli switch con SNMP", n >= 5, n)
        pg.click("#pGo"); t = time.time(); pg.wait_for_timeout(700)
        while (pg.evaluate("S.scan.running") or not pg.evaluate("S.nodes.length")) and time.time() - t < 80:
            pg.wait_for_timeout(300)
        sw = pg.evaluate("S.nodes.filter(n=>n.type==='switch').length"); dico("mappa creata", sw >= 5, sw)
        dico("produttori dei MAC leggibili", pg.evaluate("S.nodes.length") > 20)
        pg.wait_for_timeout(500); pg.evaluate("fit()"); pg.wait_for_timeout(300); pg.screenshot(path=_base.TMP + "/eseguibile.png")
        dati = os.path.join(D, "MappaLAN"); dico("dati nella stessa cartella del comando PowerShell", os.path.isdir(dati) and any(f.endswith(".json") for _, _, fs in os.walk(dati) for f in fs), os.listdir(D))
        dico("nulla accanto all'exe", not os.path.exists(os.path.join(os.path.dirname(EXE), "mappalan_dati.json")))
        r = subprocess.run([EXE, "--no-browser", "--port", "8096"], stdin=subprocess.DEVNULL, capture_output=True, encoding="utf-8", errors="replace", env=env, cwd=D, timeout=40)
        dico("aperto due volte: lo dice e non resta appeso", r.returncode == 1 and "non disponibile" in r.stderr, r.stderr[-300:])
        ferma(srv); srv, url, righe = avvia(); pg.goto(url); pg.wait_for_timeout(1000)
        dico("al riavvio ritrova il profilo", "Azienda Esempio" in pg.inner_text("#cList"))
        pg.keyboard.press("Enter"); pg.wait_for_timeout(1200); dico("con la sua mappa", pg.evaluate("S.nodes.filter(n=>n.type==='switch').length") == sw)
        dico("nessun errore nella pagina", not err, err); b.close()
finally:
    ferma(srv); ag.kill()
print("SBAGLIATE %d" % bad if bad else "tutto giusto")
sys.exit(bool(bad))
