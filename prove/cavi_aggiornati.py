"""I dati della pagina si rinnovano di continuo: i cavi devono restare disegnati, blu compresi, e coi dati nuovi."""
import _base
import importlib.util, sys, tempfile, threading, time
sp = importlib.util.spec_from_file_location("mappalan", sys.argv[1] if len(sys.argv) > 1 else _base.PROGRAMMA)
m = importlib.util.module_from_spec(sp); sys.modules["mappalan"] = m; sp.loader.exec_module(m)
import rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
a = m.App(tempfile.mktemp()); d = m.DemoNet(); a.demo = d
a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); a.start_scan()
while a.scan["running"]:
    time.sleep(.05)
ids = {n["name"]: i for i, n in a.nodes.items()}
a.links.append(dict(a=ids["sw-core"], ap=140, b=ids["sw-produzione"], bp=112, via="mac", approx=False, second=True))
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
ok = True
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME); pg = b.new_page(viewport=dict(width=1500, height=850)); pg.on("pageerror", lambda e: print("PAGEERR", e))
    pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_function("S.nodes.length>0&&routeMemo.length>0")
    conta = "[document.querySelectorAll('#view [data-extra]').length,document.querySelectorAll('#view [data-stp]').length,document.querySelectorAll('#view [data-cable]').length]"
    prima = pg.evaluate(conta)
    for k in range(3):
        r = a.rev; a.bump(); pg.wait_for_function("r=>S.rev>r", arg=r, timeout=9000); pg.wait_for_timeout(200); ora = pg.evaluate(conta)
        bene = ora == prima and prima[0] == 1 and "non raggiungibile" not in pg.inner_text("body") and pg.evaluate("routeMemo.filter(w=>w.side).every(w=>S.links.includes(w.l))")
        ok &= bene; print("ok " if bene else "NO ", "aggiornamento", k + 1, prima, ora)
    b.close()
print("tutto giusto" if ok else "SBAGLIATO"); sys.exit(not ok)
