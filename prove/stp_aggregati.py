"""Aggregazioni: le porte che ne fanno parte, date per bloccate con se stesse come altro capo, non contano.
Un blocco vero dell'aggregazione si vede una volta sola, con le sue porte arancioni sul frontale."""
import _base
import tempfile, threading, time
import mappalan as m, rete_demo; rete_demo.prepara(m)
from playwright.sync_api import sync_playwright
S = m.STP[:-1]; ok = True
d = m.DemoNet(); a = m.App(tempfile.mktemp()); a.demo = d
ip, base = d.sw["sw-uffici-p2"][:2]; mib = d.mibs[ip]; b6 = bytes.fromhex(base.replace(":", ""))
# la porta 47 ha gia' un blocco vero nella rete inventata: non si conta
su = next(p for p, b in d.adj["sw-uffici-p2"] if b in d.sw); LIB = 46; AGG, NUM = 900, 60     # su e LIB: le due porte dell'aggregazione
altro = next(b for p, b in d.adj["sw-uffici-p2"] if p == su); capo = next(p for p, b in d.adj[altro] if b == "sw-uffici-p2")


def stp(p, v, mac=b6, n=None):
    mib[m.STP + (p,)] = v; mib[S + (8, p)] = b"\x80\x00" + mac; mib[S + (9, p)] = (0x8000 | (n or p)).to_bytes(2, "big")


mib.update({m.IFT + (2, AGG): b"Bridge-Aggregation1", m.IFT + (3, AGG): 161, m.IFT + (5, AGG): 2 * 10**9, m.IFT + (6, AGG): b6, m.IFT + (7, AGG): 1,
            m.IFT + (8, AGG): 1, m.IFX + (1, AGG): b"Bridge-Aggregation1", m.IFX + (15, AGG): 2000, m.BRIDGE + (1, 4, 1, 2, NUM): AGG, m.IFT + (8, LIB + 100): 1})
for p in (su, LIB):
    mib[m.LAG + (p + 100,)] = AGG; stp(p, 2)
stp(NUM, 5)
vero = time.time; ora = [0]; m.time.time = lambda: vero() + ora[0]


def scansione():
    a.start_scan()
    while a.scan["running"]:
        time.sleep(.05)


def stati():
    n = next(n for n in a.nodes.values() if n["ip"] == ip); return [next(p["stp"] for p in n["ports"] if p["i"] == i) for i in (AGG, su + 100, LIB + 100)]


def dura():
    r = [stati()]
    for ora[0] in (ora[0], ora[0] + 40, ora[0] + 80, ora[0] + 120):
        a.poll(); r.append(stati())
    return r


def dico(cosa, avuto, atteso):
    global ok
    ok &= avuto == atteso; print("ok " if avuto == atteso else "NO ", cosa, avuto)


a.settings.update(ranges="192.168.10.0/24", selected=[v[0] for v in d.sw.values()]); scansione()
H = type("H", (m.Handler,), dict(app=a)); srv = m.Server(("127.0.0.1", 0), H); threading.Thread(target=srv.serve_forever, daemon=True).start()
with sync_playwright() as p:
    b = p.chromium.launch(**_base.CHROME)

    def pagina():
        pg = b.new_page(viewport=dict(width=1500, height=850)); pg.on("pageerror", lambda e: print("PAGEERR", e))
        pg.goto("http://127.0.0.1:%d" % srv.server_port); pg.wait_for_timeout(1500)
        r = pg.evaluate("""x=>{const n=[...N.values()].find(n=>n.ip===x[0]);return [blockedOf(n).filter(p=>p.name!=='Gi1/0/47').map(p=>p.name+' '+farOf(n,p)),x[1].map(i=>blockedPort(n.id,i))]}""", [ip, [AGG, su + 100, LIB + 100]])
        t = " ".join(pg.locator("#view [data-balloon]").all_text_contents()); pg.close(); return r, t

    dico("aggregazione attiva, anche dopo due minuti", dura(), [[5, None, None]] * 5)
    r, t = pagina(); dico("nessun avviso", (r, "Aggregation" in t or "anello" in t), ([[], [False] * 3], False))
    stp(NUM, 2, bytes.fromhex(d.sw[altro][1].replace(":", "")), capo); a.poll(); dico("blocco vero, dal monitoraggio", stati(), [2, None, None])
    r, t = pagina(); dico("un solo avviso, porte arancioni", (len(r[0]), r[1], altro in r[0][0], "anello" in t), (1, [True] * 3, True, False)); print("  ", r[0])
    scansione(); dico("blocco vero, dalla scansione", stati(), [2, None, None])
    for o in [m.STP + (NUM,), S + (8, NUM), S + (9, NUM)]:
        del mib[o]
    stp(su, 2, bytes.fromhex(d.sw[altro][1].replace(":", "")), capo); mib[m.STP + (LIB,)] = 5; scansione(); a.poll()
    dico("stato fornito solo dalle singole porte", stati(), [None, 2, 5]); r, t = pagina(); dico("il blocco si vede", r[1][:2], [True, True]); b.close()
print("tutto giusto" if ok else "SBAGLIATO")
