"""Uno switch che manda le porte tagged al posto delle untagged (HP 1820) si corregge; gli altri non cambiano."""
import _base
import mappalan as m, rete_demo; rete_demo.prepara(m)
Q = m.QBRIDGE; ok = True


def leggi(ip, scambia=(), pvid=True, solo=None):
    """scambia: VLAN con l'elenco sbagliato; solo: lo sbaglio riguarda solo queste porte."""
    d = m.DemoNet(); mib = d.mibs[ip]
    for vid in scambia:
        tutte, libere = (set(m.port_list(mib[Q + (4, 3, 1, c, vid)])) for c in (2, 4))
        giuste = libere if solo is None else {p for p in libere if p not in solo}
        nuove = giuste | {p for p in tutte - libere if p in solo} if solo else tutte - libere
        mib[Q + (4, 3, 1, 4, vid)] = bytes(sum(0x80 >> b for b in range(8) if o * 8 + b + 1 in nuove) for o in range(16))
    if not pvid:
        for o in [o for o in mib if o[:len(Q) + 4] == Q + (4, 5, 1, 1)]:
            del mib[o]
    r = m.collect(d, ip, "public")
    return r["untag"], r["tag"], r["pvid"]


VLAN = (1, 10, 20, 30, 40)
norm = lambda x: {i: sorted(v) for i, v in x.items() if v}
for ip in ("192.168.10.2", "192.168.10.3", "192.168.10.4", "192.168.10.5", "192.168.10.6"):
    u, t, pv = leggi(ip); giusto = norm(u), norm(t)
    # la rete inventata deve essere coerente, altrimenti la prova non dice nulla
    coerenti = sum(u.get(i) == [v] for i, v in pv.items())
    s = leggi(ip, VLAN); trunk = {i - 100 for i, v in t.items() if len(v) > 1 and u.get(i) == [pv[i]]}   # col PVID incoerente non si indovina
    parziale = leggi(ip, VLAN, solo=trunk)
    esiti = [(norm(x[0]), norm(x[1])) == giusto for x in (s, parziale)]
    senza = leggi(ip, VLAN, pvid=False); intatto = (norm(senza[0]), norm(senza[1])) == giusto[::-1]
    print(ip, "| porte col PVID untagged:", coerenti, "di", len(pv), "| tutto scambiato, solo trunk:", esiti, "| senza PVID non tocca:", intatto)
    ok &= coerenti > 0 and all(esiti) and intatto
print("tutto giusto" if ok else "SBAGLIATO")
