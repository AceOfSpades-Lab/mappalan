"""Rete inventata per prove e immagini: il programma non la contiene.

Uso: python prove/rete_demo.py [opzioni di mappalan.py]   apre il programma sulla rete inventata, senza salvare nulla."""
import _base
import collections, random, time
from mappalan import ARPT, BRIDGE, ENT, IFT, IFX, IPAD, O, QBRIDGE, STP, SYS


class DemoNet:
    """Rete aziendale simulata a livello di MIB: percorre lo stesso codice della rete vera."""
    port = 161
    vers = {}

    def __init__(self, interfacce=()):
        """interfacce: altre porte del firewall, come [(switch, porta, distanza dal suo MAC)]."""
        self.t0 = time.time() - 86400
        self.edges = []           # (nodo, porta, nodo, porta)
        self.sw = {}              # nome -> (ip, mac, n. porte, prefisso, lldp, descrizione, luogo)
        self.h = {}               # nome -> (ip, mac)
        rnd = random.Random(7)

        def mac(o):
            return o + ":" + ":".join("%02x" % rnd.randrange(256) for _ in range(3))

        def add_sw(n, ip, ports, pre, lldp, descr, loc):
            self.sw[n] = (ip, mac("02:1c:00")[:-2] + "00", ports, pre, lldp, descr, loc)
        add_sw("sw-core", "192.168.10.2", 96, "modulare", True, "Switch core modulare, 4 moduli da 24 porte (demo)", "Sala server")
        add_sw("sw-uffici-p1", "192.168.10.3", 72, "stack", True, "Stack di 3 switch da 24 porte PoE (demo)", "Piano 1")
        add_sw("sw-uffici-p2", "192.168.10.4", 48, "Gi1/0/", True, "Switch accesso 48 porte PoE (demo)", "Piano 2")
        add_sw("sw-magazzino", "192.168.10.5", 24, "port", False, "Switch smart 24 porte (demo)", "Magazzino")
        add_sw("sw-produzione", "192.168.10.6", 16, "port", False, "Switch industriale 16 porte (demo)", "Produzione")
        self.edges += [("sw-core", 1, "sw-uffici-p1", 24), ("sw-core", 25, "sw-uffici-p2", 48),
                       ("sw-core", 26, "sw-magazzino", 24), ("sw-magazzino", 23, "sw-produzione", 16)]
        self.dumb = {"mini-switch"}
        self.backup = [("sw-uffici-p1", 72, "sw-uffici-p2", 47),          # la seconda porta e' bloccata
                       ("sw-uffici-p2", 46, "sw-magazzino", 20)]          # qui niente LLDP: lo dice solo Spanning Tree
        self.edges.append(("sw-magazzino", 6, "mini-switch", 0))

        def host(n, ipn, at, port, o="02:5a:10"):
            self.h[n] = ("192.168.10.%d" % ipn if ipn else "", mac(o))
            self.edges.append((at, port, n, 0))
        host("fw-gateway", 1, "sw-core", 96)
        for k, n in enumerate(["srv-dc01", "srv-file", "srv-erp", "nas-backup"]):
            host(n, 10 + k, "sw-core", 49 + k * 3)
        for k, n in enumerate(["pc-amministrazione1", "pc-amministrazione2", "pc-direzione", "pc-it",
                               "pc-commerciale1", "pc-commerciale2"]):
            host(n, 50 + k, "sw-uffici-p1", 3 + k * 9)
        host("stampante-p1", 30, "sw-uffici-p1", 35)
        host("ap-piano1", 40, "sw-uffici-p1", 60)
        for k, n in enumerate(["portatile-rossi", "telefono-mobile", "tablet-sala"]):
            host(n, 120 + k, "ap-piano1", k + 1)
        host("voip-reception", 80, "sw-uffici-p2", 5)
        host("pc-reception", 60, "voip-reception", 1)
        for k, n in enumerate(["pc-tecnico1", "pc-tecnico2", "pc-tecnico3", "pc-progetti"]):
            host(n, 61 + k, "sw-uffici-p2", 9 + k)
        host("stampante-p2", 31, "sw-uffici-p2", 31)
        for k, n in enumerate(["pc-spedizioni", "lettore-barcode", "etichettatrice"]):
            host(n, 70 + k, "mini-switch", k + 1)
        host("gestione-nascosta", 9, "mini-switch", 9, "00:31:92")      # switch con SNMP spento
        host("telecamera-1", 90, "sw-magazzino", 10)
        host("telecamera-2", 91, "sw-magazzino", 11)
        for k, n in enumerate(["plc-linea1", "plc-linea2", "hmi-linea1"]):
            host(n, 100 + k, "sw-produzione", 1 + k)
        host("", 0, "sw-produzione", 9)            # un apparato visto solo come MAC
        fw = self.h["fw-gateway"][1]
        for k, (at, port, d) in enumerate(interfacce):
            v = int(fw.replace(":", ""), 16) + d
            self.h["fw-porta%d" % (k + 2)] = ("", ":".join("%02x" % (v >> s & 255) for s in range(40, -1, -8)))
            self.edges.append((at, port, "fw-porta%d" % (k + 2), 0))
        self.scanner = "pc-it"
        self.adj = collections.defaultdict(list)
        for a, ap, b, bp in self.edges:
            self.adj[a].append((ap, b))
            self.adj[b].append((bp, a))
        self.byip = {v[0]: n for n, v in list(self.h.items()) + list(self.sw.items()) if v[0]}
        self.mibs = {v[0]: self._switch_mib(n) for n, v in self.sw.items()}
        self.mibs["192.168.10.1"] = self._plain_mib("fw-gateway", "Firewall / router (demo)", 4)
        self.mibs["192.168.10.30"] = self._plain_mib("stampante-p1", "LaserJet printer (demo)", 64)
        self.flap = time.time()

    def mac(self, n):
        return self.sw[n][1] if n in self.sw else self.h[n][1]

    def next_port(self, a, target):
        for p, n in self.adj[a]:
            stack, seen = [n], {a}
            while stack:
                x = stack.pop()
                if x == target:
                    return p
                seen.add(x)
                stack += [y for _, y in self.adj[x] if y not in seen]
        return None

    def path(self, a, b):
        out = [a]
        while out[-1] != b:
            p = self.next_port(out[-1], b)
            out.append(next(n for q, n in self.adj[out[-1]] if q == p and
                            (n == b or self.next_port(n, b) is not None and self._away(out[-1], n, b))))
        return out

    def _away(self, frm, n, target):
        stack, seen = [n], {frm}
        while stack:
            x = stack.pop()
            if x == target:
                return True
            seen.add(x)
            stack += [y for _, y in self.adj[x] if y not in seen]
        return False

    def _sys(self, name, descr, loc, services):
        return {SYS + (1, 0): descr.encode(), SYS + (2, 0): O("1.3.6.1.4.1.99999.1"), SYS + (3, 0): 8640000,
                SYS + (5, 0): name.encode(), SYS + (6, 0): loc.encode(), SYS + (7, 0): services}

    def _plain_mib(self, n, descr, services):
        ip, m = self.h[n]
        mib = self._sys(n, descr, "", services)
        mib.update({IFT + (2, 1): b"eth0", IFT + (3, 1): 6, IFT + (5, 1): 10**9, IFT + (8, 1): 1, IFT + (7, 1): 1,
                    IFT + (6, 1): bytes.fromhex(m.replace(":", "")), IPAD + tuple(O(ip)): 1})
        if services & 4:
            for x, y in list(self.h.values()) + [v[:2] for v in self.sw.values()]:
                if x and x != ip:
                    mib[ARPT + (1,) + O(x)] = bytes.fromhex(y.replace(":", ""))
        return mib

    def port_name(self, n, p):
        pre = self.sw[n][3]
        if pre in ("modulare", "stack"):
            u, k = (p - 1) // 24, (p - 1) % 24 + 1
            return "ABCDEFGH"[u] + str(k) if pre == "modulare" else "Gi%d/0/%d" % (u + 1, k)
        return pre + str(p)

    def _switch_mib(self, n):
        ip, base, cnt, pre, lldp, descr, loc = self.sw[n]
        mib = self._sys(n, descr, loc, 2)
        used = {p: b for p, b in self.adj[n]}
        spare = {}
        for a, ap, b, bp in getattr(self, "backup", []):
            if n in (a, b):
                spare[ap if n == a else bp] = (b, bp) if n == a else (a, ap)
            if n == b:
                mib[STP + (bp,)] = 2
                mib[STP[:-1] + (8, bp)] = b"\x80\x00" + bytes.fromhex(self.mac(a).replace(":", ""))
                mib[STP[:-1] + (9, bp)] = (0x8000 | ap).to_bytes(2, "big")
        for p in range(1, cnt + 1):
            mib.setdefault(STP + (p,), 5 if p in used or p in spare else 1)
        trunks = {p for p, b in used.items() if b in self.sw or b in getattr(self, "dumb", ())} | set(spare)
        extra = {p: v for p, v in ((p, {"ap-piano1": {30}, "voip-reception": {40}}.get(b)) for p, b in used.items()) if v}
        home = 20 if n == "sw-produzione" else 10
        for vid, name in ((1, "Gestione"), (10, "Uffici"), (20, "Produzione"), (30, "WiFi ospiti"), (40, "Voce")):
            plain = trunks if vid == 1 else set(range(1, cnt + 1)) - trunks if vid == home else set()
            every = plain | trunks | {p for p, v in extra.items() if vid in v}
            bits = lambda ps: bytes(sum(0x80 >> b for b in range(8) if o * 8 + b + 1 in ps) for o in range((cnt + 7) // 8))
            mib.update({QBRIDGE + (4, 3, 1, 1, vid): name.encode(), QBRIDGE + (4, 3, 1, 2, vid): bits(every),
                        QBRIDGE + (4, 3, 1, 4, vid): bits(plain)})
        bb = bytes.fromhex(base.replace(":", ""))
        mib[BRIDGE + (1, 1, 0)] = bb
        mib[IPAD + O(ip)] = 1000
        if pre in ("modulare", "stack"):
            for u in range((cnt - 1) // 24 + 1):
                t = pre == "stack"
                mib.update({ENT + (c, 10 + u): v for c, v in {
                    5: 3 if t else 9, 6: u + 1, 2: b"Demo 24 porte PoE" if t else b"Demo modulo 24 porte",
                    7: ("Unit %d" % (u + 1) if t else "Slot " + "ABCDEFGH"[u]).encode(), 13: b"DEMO-24P" if t else b"DEMO-M24",
                    11: ("DEMO%s%04d" % ("ST" if t else "MD", u + 1)).encode()}.items()})
            if pre == "modulare":
                mib.update({ENT + (5, 1): 3, ENT + (13, 1): b"DEMO-CHASSIS", ENT + (11, 1): b"DEMOCH0001", ENT + (7, 1): b"Chassis"})
        for p in range(1, cnt + 1):
            i = p + 100                                   # ifIndex diverso dal numero di porta, come spesso accade
            sp = 10**10 if n == "sw-core" else 10**9
            mib.update({IFT + (2, i): ("Porta %d" % p).encode(), IFT + (3, i): 6, IFT + (5, i): min(sp, 2**32 - 1),
                        IFT + (6, i): bb[:5] + bytes([p]), IFT + (7, i): 1, IFT + (8, i): 1 if p in used or p in spare else 2,
                        IFX + (1, i): self.port_name(n, p).encode(), IFX + (15, i): sp // 10**6,
                        BRIDGE + (1, 4, 1, 2, p): i, QBRIDGE + (4, 5, 1, 1, p): 1 if used.get(p) in self.sw or p in spare else 20 if n == "sw-produzione" else 10})
            if used.get(p) in self.sw:
                mib[IFX + (18, i)] = ("verso " + used[p]).encode()
        for x in list(self.h) + list(self.sw):
            if x == n:
                continue
            # uno switch conosce un MAC solo se sta sul percorso del suo traffico
            on = set(self.path(x, self.scanner)) if x != self.scanner else set(self.sw)
            on |= set(self.path(x, "fw-gateway")) if x != "fw-gateway" else set(self.sw)
            if n in on:
                k = tuple(bytes.fromhex(self.mac(x).replace(":", "")))
                mib[QBRIDGE + (2, 2, 1, 2, 10) + k] = self.next_port(n, x)
                mib[QBRIDGE + (2, 2, 1, 3, 10) + k] = 3
        return mib

    def _live(self, ip):
        """Contatori di traffico che crescono nel tempo."""
        n, t, out = self.byip[ip], time.time() - self.t0, {}
        for p, b in self.adj[n]:
            r = random.Random(n + str(p))
            peak = {"sw-uffici-p1": 6e8, "sw-uffici-p2": 9e7, "sw-magazzino": 3e7}.get(b, r.choice([2e5, 3e6, 2e7]))
            if n != "sw-core" and b in self.sw:
                peak = {"sw-uffici-p1": 6e8, "sw-uffici-p2": 9e7}.get(n, 3e7)
            i = p + 100
            out[IFX + (6, i)] = int(peak / 8 * (t + 40 * _sin(t / 60 + p)))
            out[IFX + (10, i)] = int(peak / 20 * (t + 30 * _sin(t / 45 + p)))
            out[IFT + (14, i)] = int(t / 30) if b == "telecamera-2" else 0
        return out

    def probe(self, ip, community, known=True):
        return community == "public" and ip in self.mibs

    def get(self, ip, community, oid):
        return self.mibs.get(ip, {}).get(oid) if community == "public" else None

    def walk(self, ip, community, base, limit=60000):
        if community != "public" or ip not in self.mibs:
            return []
        mib = self.mibs[ip]
        if ip in {v[0] for v in self.sw.values()} and (base[:len(IFX)] == IFX or base[:len(IFT)] == IFT):
            mib = {**mib, **self._live(ip)}
        n = len(base)
        return sorted((o[n:], v) for o, v in mib.items() if o[:n] == base and len(o) > n)

    def ping(self, ip):
        time.sleep(0.004)
        n = self.byip.get(ip)
        if not n:
            return None
        phase = (time.time() - self.flap) % 120
        if n in ("telecamera-1", "pc-progetti") and 45 < phase < 100:
            return None
        return round(random.uniform(0.3, 2.5), 1)

    def local_arp(self):
        return {ip: m for ip, m in [v[:2] for v in self.sw.values()] + list(self.h.values()) if ip}

    def gateway(self):
        return "192.168.10.1"

    def local_ip(self):
        return self.h[self.scanner][0]

    def local_mac(self):
        return self.h[self.scanner][1]

    def name(self, ip):
        n = self.byip.get(ip, "")
        return n if not n.startswith(("ap-", "gestione-")) else ""

    def inspect(self, ip):
        n, out = self.byip.get(ip, ""), dict(web=None, ssh="", telnet=False, desktop=False, printer=False, camera=False, v3=False)
        if n == "gestione-nascosta":
            out.update(web=dict(title="Easy Smart Switch (demo)", text="Easy Smart Switch login"), telnet=True)
        elif n.startswith(("pc-", "srv-")):
            out["desktop"] = True
        return out


def _sin(x):
    import math
    return math.sin(x)


def prepara(c):
    """Aggiunge al modulo c (mappalan) la rete inventata: con app.demo = DemoNet() nulla va in rete o su disco."""
    class App(c.App):
        demo = None
        confirm_wait = property(lambda self: 0 if self.demo else 20)
        net = property(lambda self: self.demo or super(App, self).net)

        def reset(self):
            self.demo = None
            super().reset()

        def save(self):
            if not self.demo:
                super().save()
    c.DemoNet, c.App = DemoNet, App


def avvia():
    import mappalan as c
    prepara(c)

    class App(c.App):
        def __init__(self, *a, **k):
            super().__init__(*a, **k)
            self.command("new", dict(temp=True))
            self.demo = DemoNet()
            self.settings.update(ranges="192.168.10.0/24", interval=5)
            self.start_scan("discover")
    c.App = App
    c.main()


if __name__ == "__main__":
    avvia()
