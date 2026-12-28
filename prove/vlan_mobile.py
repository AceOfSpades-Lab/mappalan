"""Falso "switch non gestito" quando una VLAN e' piena di apparati che si spostano in Wi-Fi: anche dove gli spostamenti
visti sono pochi, chi sta in quella VLAN non prova nulla. In una VLAN tranquilla la deduzione deve restare."""
import _base
import random
import mappalan as m
N, ok = 8, True                                            # otto switch in fila: porta 1 verso il primo, porta 2 verso l'ultimo


def rete(vlan_in_mezzo, mobili=20):
    rnd = random.Random(7); mac = lambda: "00:" + ":".join("%02x" % rnd.randrange(256) for _ in range(5))
    fdb = [{} for _ in range(N)]; own = [mac() for _ in range(N)]

    def metti(x, dove, vlan, chi=range(N), porta=None):    # x e' collegato allo switch "dove"
        for k in chi:
            fdb[k][x] = (2 if dove > k else 1 if dove < k else porta or rnd.randrange(3, 40), vlan)
    for k, x in enumerate(own):
        metti(x, k, 1, [j for j in range(N) if j != k])
    pc = mac(); metti(pc, 0, 1)
    for _ in range(40):
        metti(mac(), rnd.randrange(N), 50)
    for _ in range(mobili):                                # ricordati su porte di accesso di due switch diversi
        a, b = rnd.sample(range(N), 2); x = mac(); metti(x, a, 50); fdb[b][x] = (rnd.randrange(3, 40), 50)
    for k in (3, 4):                                       # qui la VLAN ha molti apparati fermi: spostamenti sotto il 20%
        for _ in range(60):
            metti(mac(), k, 50, [k])
    mezzo = [mac() for _ in range(3)]
    for x in mezzo:
        fdb[3][x], fdb[4][x] = (2, vlan_in_mezzo), (1, vlan_in_mezzo)
    ifs = lambda: {i: dict(descr="p%d" % i, name="p%d" % i, alias="", type=6, speed=10**9, oper=1, admin=1, mac=None) for i in range(1, 41)}
    devs = [dict(ip="192.168.10.%d" % (k + 1), community="x", descr="switch", oid=(), name="sw%d" % k, location="", services=2, arp={},
                 ips=["192.168.10.%d" % (k + 1)], pvid={}, bridge=own[k], macs=[own[k]], switch=True, lag={}, hw=None, fdb=fdb[k], ifs=ifs())
            for k in range(N)]
    nodes, links = m.build_topology(devs, {d["ip"]: d["bridge"] for d in devs}, set(), {}, None, pc)
    vicini = lambda i: {l["b"] if l["a"] == i else l["a"] for l in links if i in (l["a"], l["b"])}
    diretto = own[4] in vicini(own[3])
    hub = any(nodes[h]["type"] == "hub" and {own[3], own[4]} <= vicini(h) for h in nodes)
    return diretto, hub


for cosa, arg, atteso in (("VLAN con apparati mobili: cavo diretto", (50,), (True, False)),
                          ("altra VLAN: switch non gestito", (60,), (False, True)),
                          ("nessun apparato mobile: switch non gestito", (50, 0), (False, True))):
    r = rete(*arg); ok &= r == atteso; print("ok " if r == atteso else "NO ", cosa, r)
print("tutto giusto" if ok else "SBAGLIATO")
