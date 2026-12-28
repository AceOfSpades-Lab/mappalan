"""Agenti SNMP finti su UDP reale + verifica della topologia contro la verita' nota."""
import _base
import sys, socket, threading, bisect, time, random
import mappalan as c,rete_demo;rete_demo.prepara(c)
c.LLDP = c.O('1.0.8802.1.1.2.1')

demo = c.DemoNet()
ok = True
def check(label, cond, info=""):
    global ok
    ok &= bool(cond)
    print("OK " if cond else "KO ", label, info)

def truth_check(nodes, links, d):
    name = lambda i: nodes[i]["name"]
    got = set()
    for l in links:
        for x, y, p in ((l["a"], l["b"], l["ap"]), (l["b"], l["a"], l["bp"])):
            if p is not None: got.add((name(x), p - 100, name(y) or y[:3]))
    exp = set()
    for a, ap, b, bp in d.edges:
        for x, xp, y in ((a, ap, b), (b, bp, a)):
            if x in d.sw: exp.add((x, xp, {"mini-switch": "Switch non gestito", "": d.h[""][1][:3]}.get(y, y)))
    return exp - got, got - exp

def scan(net, d):
    ips = list(d.byip)
    devs = [c.collect(net, i, "public") for i in ips if net.get(i, "public", c.SYS+(2,0)) is not None]
    arp = {}
    for x in devs: arp.update(x["arp"])
    return c.build_topology(devs, arp, set(ips), {i: d.name(i) for i in ips}, d.local_ip(), d.local_mac())

nodes, links = scan(demo, demo)
miss, more = truth_check(nodes, links, demo)
check("topologia demo", not miss and not more, (miss, more))
hub = [i for i in nodes if i.startswith("hub:")]
check("un solo switch non gestito", len(hub) == 1)
under = lambda i: sorted(nodes[l["a"] if l["b"] == i else l["b"]]["name"] for l in links if i in (l["a"], l["b"]))
check("host dietro mini-switch", under(hub[0]) == sorted(["sw-magazzino", "pc-spedizioni", "lettore-barcode", "etichettatrice", ""]), under(hub[0]))
ap = next(i for i, n in nodes.items() if n["name"] == "ap-piano1"); check("wifi dietro AP", len(under(ap)) == 4, under(ap))
check("radice", nodes[c.pick_root(nodes, links)]["name"] == "sw-core")

# reti casuali: LLDP presente, assente o misto, scanner in posizione qualsiasi
bad = 0
for seed in range(200):
    r = random.Random(seed)
    d = c.DemoNet.__new__(c.DemoNet)
    d.t0 = time.time(); d.flap = time.time(); d.edges = []; d.sw = {}; d.h = {}; d.dumb = set()
    m = lambda: "02:" + ":".join("%02x" % r.randrange(256) for _ in range(4)) + ":00"
    n = r.randint(1, 9); free = {}
    mode = seed % 3
    for k in range(n):
        s = "s%d" % k
        d.sw[s] = ("10.0.0.%d" % (k+1), m(), 24, "p", mode == 0 or (mode == 2 and r.random() < .5), "x", "")
        free[s] = list(range(1, 25)); r.shuffle(free[s])
        if k:
            o = "s%d" % r.randrange(k); d.edges.append((o, free[o].pop(), s, free[s].pop()))
    hs = ["fw-gateway"] + ["h%d" % k for k in range(r.randint(2, 20))]
    for k, h in enumerate(hs):
        o = "s%d" % r.randrange(n)
        if not free[o]: continue
        d.h[h] = ("10.0.1.%d" % (k+1), m()); d.edges.append((o, free[o].pop(), h, 0))
    d.scanner = r.choice([h for h in d.h if h != "fw-gateway"])
    d.adj = c.collections.defaultdict(list)
    for a, ap_, b, bp in d.edges: d.adj[a].append((ap_, b)); d.adj[b].append((bp, a))
    d.byip = {v[0]: k for k, v in list(d.h.items()) + list(d.sw.items())}
    d.mibs = {v[0]: d._switch_mib(k) for k, v in d.sw.items()}
    d.mibs["10.0.1.1"] = d._plain_mib("fw-gateway", "router", 4)
    ns, ls = scan(d, d)
    d.edges = d.edges
    miss, more = truth_check(ns, ls, d) if "" in d.h else truth_check(ns, ls, type("T", (), dict(edges=d.edges, sw=d.sw, h={"": ("", "zz")}))())
    if miss or more:
        bad += 1
        if bad < 4: print("  seed", seed, "mode", mode, "mancano", miss, "in piu'", more)
check("200 reti casuali", bad == 0, "%d errate" % bad)

# agenti UDP su 127.0.0.x
def agent(ip, mib, port):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((ip, port))
    keys = sorted(mib)
    def val(v):
        if isinstance(v, bytes): return c.tlv(4, v)
        if isinstance(v, tuple): return c.enc_oid(v)
        return c.enc_int(v, 0x46 if v > 2**31 else 2)
    def loop():
        while True:
            data, addr = s.recvfrom(65535)
            _, m, _ = c.dec_tlv(data, 0); _, ver, i = c.dec_tlv(m, 0); _, com, i = c.dec_tlv(m, i); tag, p, _ = c.dec_tlv(m, i)
            if com != b"public": continue
            _, rid, i = c.dec_tlv(p, 0); _, _, i = c.dec_tlv(p, i); _, mr, i = c.dec_tlv(p, i); _, vb, _ = c.dec_tlv(p, i)
            _, one, _ = c.dec_tlv(vb, 0); _, o, _ = c.dec_tlv(one, 0); o = c.dec_oid(o); out = b""
            if tag == 0xA0:
                out = c.tlv(0x30, c.enc_oid(o) + (val(mib[o]) if o in mib else b"\x80\x00"))
            else:
                k = bisect.bisect_right(keys, o)
                for q in range(int.from_bytes(mr, "big") if tag == 0xA5 else 1):
                    if k + q < len(keys): out += c.tlv(0x30, c.enc_oid(keys[k+q]) + val(mib[keys[k+q]]))
                    else: out += c.tlv(0x30, c.enc_oid(o) + b"\x82\x00"); break
            body = c.tlv(2, rid) + c.enc_int(0) + c.enc_int(0) + c.tlv(0x30, out)
            s.sendto(c.tlv(0x30, c.tlv(2, ver) + c.tlv(4, com) + c.tlv(0xA2, body)), addr)
    threading.Thread(target=loop, daemon=True).start()
for ip, mib in demo.mibs.items():
    agent("127.0.10." + ip.rsplit(".")[-1], mib, 1161)
for ver in ("2c", "1"):
    real = c.RealNet(ver, 1161)
    w = [real.walk("127.0.10.3", "public", b) for b in (c.IFT, c.QBRIDGE, c.LLDP)]
    demo._live = lambda ip: {}
    check("walk UDP v" + ver, w == [demo.walk("192.168.10.3", "public", b) for b in (c.IFT, c.QBRIDGE, c.LLDP)], [len(x) for x in w])
check("community errata", c.RealNet("2c", 1161).get("127.0.10.3", "sbagliata", c.SYS+(2,0)) is None)
if "serve" in sys.argv: time.sleep(600)
for t, e in (("10.0.0.0/30", 2), ("10.0.0.5-9", 5), ("10.0.0.5 - 10.0.0.6, 10.1.1.1", 3)): check("intervallo " + t, len(c.parse_ranges(t)) == e)
for t in ("abc", "10.0.0.0/8", "10.0.0.9-5"):
    try: c.parse_ranges(t); check("rifiuta " + t, False)
    except ValueError as e: check("rifiuta " + t, True, e)
print("TUTTO OK" if ok else "CI SONO ERRORI")
