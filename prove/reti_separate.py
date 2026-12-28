"""Switch con due reti separate su cavi diversi (come i bridge dei MikroTik): niente porte mescolate, secondi cavi compresi."""
import _base
import collections, importlib.util, random, sys
sp = importlib.util.spec_from_file_location("c", sys.argv[1]); c = importlib.util.module_from_spec(sp); sp.loader.exec_module(c)
R = int(sys.argv[2]); arps = next((x for x in sys.argv if x in ("parte", "no")), "si"); bad = extra = 0
for seed in range(R):
    r = random.Random(seed); n = r.randint(3, 9); port = collections.Counter(); own = {}
    mac = lambda: "02:" + ":".join("%02x" % r.randrange(256) for _ in range(5))
    main = {s: mac() for s in range(n)}; own = {s: [main[s]] for s in range(n)}

    def new(s):
        port[s] += 1
        return port[s]

    def cable(net, a, b):                       # nella rete si vedono anche i MAC delle due porte
        p, q = new(a), new(b); net["e"].append((a, p, b, q))
        for s in (a, b):
            m = mac(); own[s].append(m); net["m"].append((m, s, 0))
    one, two = dict(e=[], m=[(main[s], s, 0) for s in range(n)]), dict(e=[], m=[])
    for s in range(1, n):
        cable(one, r.randrange(s), s)
    # seconda rete: su alcuni switch, a volte sullo stesso cavo della prima, a volte su un cavo suo
    some = r.sample(range(n), r.randint(2, n)); inn = [some[0]]; sep = []
    for s in some[1:]:
        old = [e for e in one["e"] if {e[0], e[2]} & {s} and ({e[0], e[2]} - {s}) & set(inn)]
        if old and r.random() < .5:
            two["e"].append(old[0])
        else:
            cable(two, r.choice(inn), s); sep.append(two["e"][-1])
        inn.append(s)
    pc = []
    for net, where in ((one, range(n)), (two, inn)):
        for _ in range(r.randint(8, 40)):
            s = r.choice(list(where)); m = mac(); net["m"].append((m, s, new(s))); pc.append(m)
    fdb = {s: {} for s in range(n)}
    for net in (one, two):
        adj = collections.defaultdict(list)
        for a, p, b, q in net["e"]:
            adj[a].append((p, b)); adj[b].append((q, a))
        for m, s, p in net["m"]:
            st = [(s, None)]
            while st:
                x, back = st.pop()
                if x != s or p:
                    fdb[x][m] = (p if x == s else back, 1)
                for _, y in adj[x]:
                    if m not in fdb[y] and y != s:
                        st.append((y, next(q for q, z in adj[y] if z == x)))
    devs = [dict(ip="10.0.0.%d" % (s + 1), community="x", descr="switch", oid=(), name="s%d" % s, location="", services=2, arp={},
                 ips=["10.0.0.%d" % (s + 1)], pvid={}, bridge=main[s], macs=own[s], switch=True, lag={}, hw=None, fdb=fdb[s],
                 ifs={p: dict(descr="", name=str(p), alias="", type=6, speed=10**9, oper=1, admin=1, mac=None) for p in range(1, port[s] + 1)})
            for s in range(n)]
    # l'ARP degli switch puo' mancare, e il MAC di base puo' essere quello di una porta qualsiasi
    arp = {"10.0.0.%d" % (s + 1): main[s] for s in main if arps == "si" or arps == "parte" and r.random() < .5}
    if arps != "si":
        for d in devs:
            d["bridge"] = r.choice(d["macs"])
            d["mgmt"] = main[int(d["name"][1:])]           # dichiarato dallo switch, letto da ipAddrTable
    ns, ls = c.build_topology(devs, arp, set(), {}, None, r.choice(pc))
    num = {i: int(v["name"][1:]) for i, v in ns.items() if v["type"] == "switch"}
    got = {frozenset([(num[l["a"]], l["ap"]), (num[l["b"]], l["bp"])]) for l in ls if l["a"] in num and l["b"] in num}
    exp = {frozenset([(a, p), (b, q)]) for a, p, b, q in one["e"] + sep}
    extra += len(sep)
    if got != exp:
        bad += 1
        if "v" in sys.argv and bad < 4:
            print(seed, "mancano", [sorted(x) for x in exp - got], "in piu'", [sorted(x) for x in got - exp])
print("reti errate: %d su %d | secondi cavi: %d" % (bad, R, extra))
sys.exit(bool(bad))
