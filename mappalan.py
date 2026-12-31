#!/usr/bin/env python3
"""
MappaLAN - scoperta e monitoraggio della topologia fisica di una rete locale.

Uso:
    python mappalan.py                 avvia e apre il browser su http://127.0.0.1:8090
    python mappalan.py --port 9000     cambia porta
    python mappalan.py --host 0.0.0.0 --password SEGRETA
                                       accesso da altri PC (la password e' obbligatoria)

Richiede solo Python 3.8 o successivo. Usa il programma soltanto su reti che amministri.
"""
import argparse, base64, collections, copy, csv, hmac, io, ipaddress, json, os, platform, random
import http.client, re, secrets, smtplib, socket, ssl, struct, subprocess, sys, threading, time, uuid, webbrowser, zlib
from concurrent.futures import ThreadPoolExecutor, wait
from email.message import EmailMessage
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

WIN = platform.system() == "Windows"
MAC_OS = platform.system() == "Darwin"
MAX_ADDR = 4096
VERSION = "3.35"
MAP_FORMAT = 6           # cambia quando le mappe salvate da versioni precedenti non sono affidabili

# ============================================================ SNMP v1 / v2c

END = object()            # fine della MIB o oggetto assente


def O(s):
    return tuple(int(x) for x in s.split("."))


def _len(n):
    if n < 128:
        return bytes([n])
    b = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(b)]) + b


def tlv(tag, body):
    return bytes([tag]) + _len(len(body)) + body


def enc_int(n, tag=2):
    return tlv(tag, n.to_bytes(n.bit_length() // 8 + 1, "big", signed=True))


def enc_oid(oid):
    out = bytearray()
    for v in (oid[0] * 40 + oid[1],) + tuple(oid[2:]):
        part = [v & 0x7F]
        v >>= 7
        while v:
            part.append(0x80 | (v & 0x7F))
            v >>= 7
        out += bytes(reversed(part))
    return tlv(6, bytes(out))


def dec_tlv(b, i):
    tag, n = b[i], b[i + 1]
    i += 2
    if n & 0x80:
        k = n & 0x7F
        n = int.from_bytes(b[i:i + k], "big")
        i += k
    if i + n > len(b):
        raise ValueError("pacchetto SNMP troncato")
    return tag, b[i:i + n], i + n


def dec_oid(b):
    vals, v = [], 0
    for c in b:
        v = (v << 7) | (c & 0x7F)
        if not c & 0x80:
            vals.append(v)
            v = 0
    if not vals:
        return ()
    first = min(vals[0] // 40, 2)
    return (first, vals[0] - first * 40) + tuple(vals[1:])


def dec_val(tag, b):
    if tag == 0x02:
        return int.from_bytes(b, "big", signed=True)
    if tag == 0x04 or tag == 0x44:
        return b
    if tag == 0x06:
        return dec_oid(b)
    if tag == 0x40:
        return ".".join(map(str, b))
    if tag in (0x41, 0x42, 0x43, 0x46):
        return int.from_bytes(b, "big")
    if tag in (0x80, 0x81, 0x82):
        return END
    return None


def snmp_request(ip, community, pdu, oids, version=1, a=0, b=0, timeout=1.2, retries=1, port=161):
    """pdu: 0 get, 1 getnext, 5 getbulk. Restituisce [(oid, valore)] oppure None."""
    rid = random.randint(1, 0x7FFFFFFF)
    binds = b"".join(tlv(0x30, enc_oid(o) + b"\x05\x00") for o in oids)
    body = enc_int(rid) + enc_int(a) + enc_int(b) + tlv(0x30, binds)
    msg = tlv(0x30, enc_int(version) + tlv(4, community.encode()) + tlv(0xA0 | pdu, body))
    for _ in range(retries + 1):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.sendto(msg, (ip, port))
            limit = time.monotonic() + timeout
            while True:
                left = limit - time.monotonic()
                if left <= 0:
                    break
                s.settimeout(left)
                data = s.recv(65535)
                try:
                    _, m, _ = dec_tlv(data, 0)
                    _, _, i = dec_tlv(m, 0)
                    _, _, i = dec_tlv(m, i)
                    ptag, p, _ = dec_tlv(m, i)
                    _, r, i = dec_tlv(p, 0)
                    if ptag != 0xA2 or int.from_bytes(r, "big", signed=True) != rid:
                        continue
                    _, err, i = dec_tlv(p, i)
                    _, _, i = dec_tlv(p, i)
                    if int.from_bytes(err, "big"):
                        return []
                    _, vb, _ = dec_tlv(p, i)
                    out, i = [], 0
                    while i < len(vb):
                        _, one, i = dec_tlv(vb, i)
                        _, o, j = dec_tlv(one, 0)
                        t, v, _ = dec_tlv(one, j)
                        out.append((dec_oid(o), dec_val(t, v)))
                    return out
                except (ValueError, IndexError):
                    continue
        except OSError:
            pass
        finally:
            s.close()
    return None


def reply_id(data):
    """Numero della richiesta a cui risponde un pacchetto SNMP, oppure None."""
    try:
        _, m, _ = dec_tlv(data, 0)
        _, _, i = dec_tlv(m, 0)
        _, _, i = dec_tlv(m, i)
        tag, p, _ = dec_tlv(m, i)
        return int.from_bytes(dec_tlv(p, 0)[1], "big", signed=True) if tag == 0xA2 else None
    except (ValueError, IndexError):
        return None


def snmp_v3_active(ip, port=161):
    """Chiede l'identificativo del motore SNMPv3: risponde solo chi ha la v3 attiva."""
    usm = tlv(0x30, tlv(4, b"") + enc_int(0) + enc_int(0) + tlv(4, b"") * 3)
    pdu = tlv(0xA0, enc_int(1) + enc_int(0) + enc_int(0) + tlv(0x30, b""))
    head = tlv(0x30, enc_int(random.randint(1, 2**30)) + enc_int(65507) + tlv(4, b"\x04") + enc_int(3))
    msg = tlv(0x30, enc_int(3) + head + tlv(4, usm) + tlv(0x30, tlv(4, b"") * 2 + pdu))
    for _ in range(2):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.5)
        try:
            s.sendto(msg, (ip, port))
            _, m, _ = dec_tlv(s.recv(65535), 0)
            return dec_tlv(m, 0)[1] == b"\x03"
        except (OSError, ValueError, IndexError):
            pass
        finally:
            s.close()
    return False


class RealNet:
    """Accesso alla rete vera: SNMP, ping, ARP, nomi."""

    def __init__(self, version="2c", port=161, vers=None, bulk=None, prefer=None):
        self.v = 0 if version == "1" else 1
        self.prefer = prefer or {}                    # versione scelta per ciascuna community
        self.port = port
        self.vers = {} if vers is None else vers      # versione che funziona per ciascun IP
        self.bulk, self.dead = {} if bulk is None else bulk, set()

    def order(self, community):
        """Prima la versione scelta per quella community, poi l'altra."""
        v = self.prefer.get(community, self.v)
        return v, 1 - v

    def probe(self, ip, community, known=True):
        """Prova entrambe le versioni SNMP e ricorda quella che risponde."""
        for v in self.order(community):
            for pdu, oid in ((0, SYS + (2, 0)), (1, SYS)):
                r = snmp_request(ip, community, pdu, [oid], v, timeout=2.0 if known else 1.2,
                                 retries=3 if known else 1, port=self.port)
                if r is None:
                    break                             # silenzio: inutile insistere con questa versione
                if r and r[0][1] is not END:
                    self.vers[ip] = v
                    return True
        return False

    def find(self, ip, comms, known=True):
        """Prima community che funziona. Le prova tutte nello stesso momento: chi non ha SNMP costa pochi secondi."""
        todo, hits = {}, set()
        for c in comms:
            for v in self.order(c):
                rid = random.randint(1, 0x7FFFFFFF)
                body = enc_int(rid) + enc_int(0) * 2 + tlv(0x30, tlv(0x30, enc_oid(SYS + (2, 0)) + b"\x05\x00"))
                todo[rid] = c, tlv(0x30, enc_int(v) + tlv(4, c.encode()) + tlv(0xA0, body))
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            for _ in range(4 if known else 2):
                for rid, (c, msg) in todo.items():
                    try:
                        s.sendto(msg, (ip, self.port))
                    except OSError:
                        pass
                    time.sleep(0.01)
                limit = time.monotonic() + (1.5 if known else 1.2)
                while time.monotonic() < limit:
                    s.settimeout(max(0.01, limit - time.monotonic()))
                    try:
                        rid = reply_id(s.recv(65535))
                    except socket.timeout:
                        break
                    except OSError:                   # Windows segnala qui "porta non raggiungibile"
                        continue
                    if rid in todo:
                        hits.add(todo[rid][0])
                        limit = min(limit, time.monotonic() + 0.3)
                if hits:
                    break
        finally:
            s.close()
        return next((c for c in comms if c in hits and self.probe(ip, c)), None)

    def get(self, ip, community, oid):
        r = snmp_request(ip, community, 0, [oid], self.vers.get(ip, self.order(community)[0]), port=self.port)
        if not r or r[0][1] is END:
            return None
        return r[0][1]

    def walk(self, ip, community, base, limit=60000):
        out, seen, cur, n = [], set(), base, len(base)
        v = self.vers.get(ip, self.order(community)[0])
        size = self.bulk.get(ip, 25) if v else 1
        if ip in self.dead:
            return out

        def ask(size, timeout, retries):
            if size > 1:
                return snmp_request(ip, community, 5, [cur], 1, 0, size, timeout, retries, self.port)
            return snmp_request(ip, community, 1, [cur], v, 0, 0, timeout, retries, self.port)
        first, stop, waits = True, time.monotonic() + 300, [1, 3]
        while len(out) < limit:
            if time.monotonic() > stop:               # risponde, ma all'infinito o troppo lentamente
                self.dead.add(ip)
                return out
            r = ask(1 if first else size, 1.0 if first else 2.0, 3 if first else 2)
            if not r and not first and size > 1:      # alcuni switch non reggono risposte grandi
                for smaller in (8, 1):
                    if smaller < size:
                        r = ask(smaller, 1.5, 2)
                        if r:
                            size = self.bulk[ip] = smaller
                            break
            if not r and out and (v or r is None):
                # si e' fermato a meta' tabella: spesso e' solo occupato. Fermarsi qui farebbe sparire delle porte
                while not r and waits:
                    time.sleep(waits.pop(0))
                    r = ask(1, 1.5, 2)
            first = False
            if not r:
                # tabella non gestita (silenzio) oppure apparato irraggiungibile? Si rinuncia solo nel secondo caso
                if r is None and snmp_request(ip, community, 1, [SYS], v, timeout=1.5, retries=4, port=self.port) is None:
                    self.dead.add(ip)
                return out
            for oid, val in r:
                # alcune tabelle MAC non sono ordinate: ci si ferma solo su una voce gia' vista
                if val is END or oid[:n] != base or oid in seen:
                    return out
                seen.add(oid)
                out.append((oid[n:], val))
                cur = oid
        return out

    def ping(self, ip):
        if WIN:
            cmd = ["ping", "-n", "1", "-w", "1000", ip]
        elif MAC_OS:
            cmd = ["ping", "-c", "1", "-W", "1000", ip]
        else:
            cmd = ["ping", "-c", "1", "-W", "1", ip]
        t = time.monotonic()
        try:
            p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                               stdin=subprocess.DEVNULL, timeout=4,
                               creationflags=0x08000000 if WIN else 0)
        except (OSError, subprocess.TimeoutExpired):
            return None
        # Windows termina con 0 anche per "host non raggiungibile": conta solo se c'e' il TTL
        if p.returncode or b"ttl=" not in p.stdout.lower():
            return None
        m = re.search(rb"[=<]\s*([\d.,]+)\s*ms", p.stdout)
        if m:
            return float(m.group(1).replace(b",", b"."))
        return (time.monotonic() - t) * 1000

    def local_arp(self):
        try:
            if os.path.exists("/proc/net/arp"):
                with open("/proc/net/arp") as f:
                    txt = f.read()
            else:
                txt = subprocess.run(["arp", "-a"], stdout=subprocess.PIPE, timeout=15,
                                     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL,
                                     creationflags=0x08000000 if WIN else 0
                                     ).stdout.decode(errors="replace")
        except (OSError, subprocess.TimeoutExpired):
            return {}
        out = {}
        for line in txt.splitlines():
            i = re.search(r"\b(\d+\.\d+\.\d+\.\d+)\b", line)
            m = re.search(r"\b([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})\b", line)
            if i and m:
                mac = ":".join(x.zfill(2).lower() for x in re.split("[:-]", m.group(1)))
                if good_mac(mac):
                    out[i.group(1)] = mac
        return out

    def local_ip(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            s.connect(("192.0.2.1", 9))      # non invia pacchetti: serve solo a scegliere l'interfaccia
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"
        finally:
            s.close()

    def gateway(self):
        """IP del gateway predefinito di questo PC, per la scheda che usa la rete."""
        me, out = self.local_ip(), []
        try:
            if os.path.exists("/proc/net/route"):
                with open("/proc/net/route") as f:
                    for r in (x.split() for x in f.read().splitlines()[1:]):
                        if r[1] == r[7] == "00000000" and int(r[3], 16) & 2:
                            out.append((0, int(r[6]), socket.inet_ntoa(int(r[2], 16).to_bytes(4, sys.byteorder))))
            elif WIN:
                txt = subprocess.run(["route", "print", "-4", "0.0.0.0"], stdout=subprocess.PIPE, timeout=15,
                                     stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, creationflags=0x08000000
                                     ).stdout.decode(errors="replace")
                for m in re.finditer(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+(\d+\.\d+\.\d+\.\d+)\s+(\S+)\s+(\d+)\s*$", txt, re.M):
                    out.append((m.group(2) != me, int(m.group(3)), m.group(1)))
            else:
                txt = subprocess.run(["netstat", "-rn"], stdout=subprocess.PIPE, timeout=15, stderr=subprocess.DEVNULL,
                                     stdin=subprocess.DEVNULL).stdout.decode(errors="replace")
                out += [(0, k, g) for k, g in enumerate(re.findall(r"^default\s+(\d+\.\d+\.\d+\.\d+)\s", txt, re.M))]
        except (OSError, subprocess.TimeoutExpired, ValueError, IndexError):
            return ""
        return min(out)[2] if out else ""

    def local_mac(self):
        n = uuid.getnode()
        return None if n >> 40 & 1 else ":".join("%02x" % (n >> s & 255) for s in range(40, -1, -8))

    def inspect(self, ip):
        return bounded(lambda: inspect_host(ip, self.port), 25)

    def name(self, ip):
        try:
            n = socket.gethostbyaddr(ip)[0]
            if n and n != ip:
                return n.split(".")[0]
        except (OSError, UnicodeError):
            pass
        return netbios_name(ip)


def bounded(fn, seconds):
    """Risultato di fn, oppure None se non finisce in tempo."""
    box = []

    def job():
        try:
            box.append(fn())
        except Exception:                             # una pagina anomala non deve fermare la scansione
            pass
    t = threading.Thread(target=job, daemon=True)
    t.start()
    t.join(seconds)
    return box[0] if box else None


def netbios_name(ip):
    q = struct.pack(">HHHHHH", random.randint(1, 65535), 0, 1, 0, 0, 0)
    q += b"\x20CK" + b"A" * 30 + b"\x00\x00\x21\x00\x01"
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.settimeout(0.8)
    try:
        s.connect((ip, 137))
        s.send(q)
        d = s.recv(2048)
        for k in range(d[56]):
            e = d[57 + k * 18:75 + k * 18]
            if len(e) == 18 and e[15] == 0 and not e[16] & 0x80:
                return label(e[:15])
    except (OSError, IndexError):
        pass
    finally:
        s.close()
    return ""


def send_wol(mac):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    try:
        s.sendto(b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16, ("255.255.255.255", 9))
    finally:
        s.close()


# ============================================================ raccolta dati

def good_mac(m):
    return bool(m) and m != "00:00:00:00:00:00" and not int(m[:2], 16) & 1


def mac_of(v):
    if isinstance(v, bytes) and len(v) == 6:
        return ":".join("%02x" % c for c in v)
    return None


def text(v):
    """Testo leggibile, oppure stringa vuota se l'apparato ha mandato byte che non sono testo."""
    if isinstance(v, bytes):
        v = v.strip(b"\x00 \t\r\n")
        try:
            t = v.decode("utf-8")
        except UnicodeDecodeError:
            t = v.decode("cp1252", "replace")          # apparati piu' vecchi: lettere accentate a un byte
            plain = sum(c.isascii() and c.isalnum() for c in t)
            odd = [c for c in t if not c.isascii()]
            if "\ufffd" in t or plain < 3 or plain < 2 * len(odd) or not all(c.isalpha() or c in "°®™–’" for c in odd):
                return ""
        if any(not c.isprintable() and c not in "\r\n\t" for c in t):
            return ""
        v = t
    if not isinstance(v, str):
        return "" if v is None or v is END else str(v)
    return "".join(c for c in v if c >= " " or c == "\n").strip()


def label(v):
    """Nome di apparato o porta: deve contenere almeno una lettera o una cifra."""
    if raw_mac(v):
        return ""
    t = text(v)
    return t if any(c.isalnum() for c in t) else ""


def raw_mac(v):
    """Alcuni apparati mettono nel campo del nome i 6 byte del loro MAC, o il MAC scritto come testo."""
    if not isinstance(v, bytes):
        return None
    if len(v) == 6 and not all(48 <= c <= 57 or 65 <= c <= 90 or 97 <= c <= 122 or c in b"-_. " for c in v):
        m = mac_of(v)
    else:
        h = re.sub(rb"[:.\-\s]", b"", v)
        m = mac_of(bytes.fromhex(h.decode())) if re.fullmatch(rb"[0-9A-Fa-f]{12}", h) else None
    return m if good_mac(m) else None


def scrub(v):
    """Toglie dai dati salvati con le versioni precedenti i nomi illeggibili."""
    if isinstance(v, dict):
        return {k: scrub(x) for k, x in v.items()}
    if isinstance(v, list):
        return [scrub(x) for x in v]
    return "" if isinstance(v, str) and "\ufffd" in v else v


SYS = O("1.3.6.1.2.1.1")
IFT = O("1.3.6.1.2.1.2.2.1")
IFX = O("1.3.6.1.2.1.31.1.1.1")
BRIDGE = O("1.3.6.1.2.1.17")
QBRIDGE = BRIDGE + (7, 1)
STP = BRIDGE + (2, 15, 1, 3)            # 1 disabilitata, 2 bloccata, 3-4 in transizione, 5 inoltra, 6 guasta
VTP = O("1.3.6.1.4.1.9.9.46.1.3.1.1.2")
ARPT = O("1.3.6.1.2.1.4.22.1.2")
ARPN = O("1.3.6.1.2.1.4.35.1.4")         # tabella ARP piu' recente (IP-MIB)
IPAD = O("1.3.6.1.2.1.4.20.1.2")
ENT = O("1.3.6.1.2.1.47.1.1.1.1")
STACK = O("1.3.6.1.2.1.31.1.2.1.3")      # quale interfaccia poggia su quale (VLAN, bridge, aggregazioni)
LAG = O("1.2.840.10006.300.43.1.2.1.1.13")


def collect(net, ip, comm):
    """Interroga un dispositivo SNMP e restituisce tutto cio' che serve alla topologia."""
    def col(base, community=comm):
        return dict(net.walk(ip, community, base))

    def by_if(base):
        return {k[-1]: v for k, v in col(base).items() if k}

    def nums(base, community=comm):
        """Come by_if, ma solo valori numerici: un apparato difettoso puo' mandare altro."""
        return {k[-1]: v for k, v in col(base, community).items() if k and isinstance(v, int)}

    def quad(k):
        return ".".join(map(str, k)) if len(k) == 4 and max(k) < 256 else ""

    s = {k[0]: v for k, v in col(SYS).items() if len(k) == 2 and k[0] <= 7}
    d = dict(ip=ip, community=comm, descr=text(s.get(1)), oid=s.get(2) or (), name=label(s.get(5)),
             location=text(s.get(6)), services=s.get(7) if isinstance(s.get(7), int) else 0,
             ifs={}, fdb={}, arp={}, ips=[ip], pvid={}, bridge=None)

    cols = {n: by_if(IFT + (c,)) for n, c in dict(descr=2, mac=6).items()}
    cols.update({n: nums(IFT + (c,)) for n, c in dict(type=3, speed=5, admin=7, oper=8).items()})
    cols.update({n: by_if(IFX + (c,)) for n, c in dict(name=1, alias=18).items()}, high=nums(IFX + (15,)))
    d["short"] = whole_ports(net, ip, comm, cols, by_if)
    for i in sorted(set(cols["descr"]) | set(cols["type"]) | set(cols["oper"])):
        high = cols["high"].get(i) or 0
        d["ifs"][i] = dict(descr=text(cols["descr"].get(i)), name=label(cols["name"].get(i)),
                           alias=text(cols["alias"].get(i)), type=cols["type"].get(i) or 0,
                           speed=high * 10**6 if high else cols["speed"].get(i) or 0,
                           oper=cols["oper"].get(i) or 0, admin=cols["admin"].get(i) or 0,
                           mac=mac_of(cols["mac"].get(i)))

    for k, v in col(IPAD).items():
        a = quad(k)
        if a:
            if a == ip and isinstance(v, int):        # il MAC dell'interfaccia su cui sta l'IP di gestione
                m = d["ifs"].get(v, {}).get("mac")
                d["mgmt"] = m if good_mac(m) else None
            if not a.startswith("127.") and a not in d["ips"]:
                d["ips"].append(a)
    for k, v in col(ARPT).items():
        m = mac_of(v)
        if quad(k[1:]) and good_mac(m):
            d["arp"][quad(k[1:])] = m
    for k, v in col(ARPN).items():
        m = mac_of(v)
        if k[1:3] == (1, 4) and quad(k[3:]) and good_mac(m):
            d["arp"].setdefault(quad(k[3:]), m)

    d["hw"] = hardware(net, ip, comm)
    lag = {k: v for k, v in nums(LAG).items() if v and v in d["ifs"]}
    d["lag"] = lag
    over = collections.defaultdict(list)
    for k, v in col(STACK).items():
        if len(k) == 2 and v == 1 and k[0] and k[1]:
            over[k[0]].append(k[1])
            if d["ifs"].get(k[0], {}).get("type") == 161 and k[1] in d["ifs"]:
                lag.setdefault(k[1], k[0])
    d["logical"] = logical_ifs(d, over)

    # --- tabelle di inoltro (MAC -> porta)
    base = mac_of(net.get(ip, comm, BRIDGE + (1, 1, 0)))
    d["bridge"] = base if good_mac(base) else None
    raw = nums(BRIDGE + (1, 4, 1, 2))
    many = net.get(ip, comm, BRIDGE + (1, 2, 0)) if raw else 0
    if isinstance(many, int) and len(raw) < many:     # tabella letta a meta'
        raw.update(nums(BRIDGE + (1, 4, 1, 2)))
    port_if = {k: v for k, v in raw.items() if v}
    asked, misses = set(), []

    def bridge_if(p):
        """Interfaccia di una porta di bridge. Se nella tabella manca, la si chiede da sola."""
        if port_if and p not in port_if and p not in asked and len(misses) < 3:
            asked.add(p)
            v = net.get(ip, comm, BRIDGE + (1, 4, 1, 2, p))
            if isinstance(v, int) and v:
                port_if[p] = v
            else:
                misses.append(p)
        return port_if.get(p, p)

    phys = [i for i, f in sorted(d["ifs"].items()) if f["type"] in (6, 62, 69, 117)
            and i not in d["logical"]]

    def to_if(p):
        i = bridge_if(p)
        if p not in port_if and p not in d["ifs"] and 0 < p <= len(phys):
            i = phys[p - 1]                           # manca la tabella di conversione: si va per posizione
        i = d["logical"].get(i) or i                  # MAC visto su una VLAN: conta la porta fisica sotto
        return lag.get(i, i)

    d["stp"], d["stp_vlans"], d["desig"], d["stpid"] = {}, {}, {}, {}

    def read_stp(community, vlan=None):
        table, own = col(STP, community), {d["bridge"]} | {f["mac"] for f in d["ifs"].values()}
        if table:
            who, port = (col(STP[:-1] + (c,), community) for c in (8, 9))
            ids = own_ids({k: bridge_peer(who.get(k), port.get(k)) for k, v in table.items() if v == 5}, own)
            for k, n in ids.items():
                d["stpid"].setdefault(port_if.get(k[-1], k[-1]), n)
            pairs = [(k[-1], n) for k, n in ids.items()]
            for k, v in table.items():
                i, peer = bridge_if(k[-1]), bridge_peer(who.get(k), port.get(k))
                if v in (2, 6) and peer:
                    d["desig"].setdefault(i, peer)
                if v == 2 and echo_port(peer, own, k[-1], pairs):
                    table[k] = 3                      # in transizione: se dura, lo segnala il monitoraggio
        for k, v in table.items():
            i = bridge_if(k[-1])
            if v in (1, 2, 3, 4, 5, 6) and i in d["ifs"]:
                if vlan is None:
                    d["stp"][i] = v
                elif v in (2, 6):                     # Cisco: una porta puo' essere bloccata solo in alcune VLAN
                    d["stp"][i] = v
                    d["stp_vlans"].setdefault(i, []).append(vlan)
                else:
                    d["stp"].setdefault(i, v)

    def read_fdb(community, vlan):
        table = col(BRIDGE + (4, 3, 1, 2), community)
        status = col(BRIDGE + (4, 3, 1, 3), community) if table else {}
        for k, p in table.items():
            if len(k) == 6 and max(k) < 256 and p and isinstance(p, int) and status.get(k) != 4:
                m = ":".join("%02x" % x for x in k)
                if good_mac(m):
                    d["fdb"].setdefault(m, (to_if(p), vlan))

    qtab = col(QBRIDGE + (2, 2, 1, 2))
    # la tabella MAC riporta un numero interno (FID), che su alcuni switch non e' il numero della VLAN
    same = collections.defaultdict(set)
    for k, f in (col(QBRIDGE + (4, 2, 1, 3)) if qtab else {}).items():
        if k and isinstance(f, int):
            same[f].add(k[-1])
    fids = {f: min(v) if len(v) == 1 else None for f, v in same.items()}
    qstat = col(QBRIDGE + (2, 2, 1, 3)) if qtab else {}
    for k, p in qtab.items():
        if len(k) == 7 and max(k[1:]) < 256 and p and isinstance(p, int) and qstat.get(k) != 4:
            m = ":".join("%02x" % x for x in k[1:])
            if good_mac(m):
                d["fdb"].setdefault(m, (to_if(p), fids.get(k[0], k[0])))
    read_fdb(comm, None)
    read_stp(comm)
    if tuple(d["oid"][:7] if isinstance(d["oid"], tuple) else ()) == O("1.3.6.1.4.1.9"):       # Cisco: una tabella per VLAN
        vlans = sorted({k[-1] for k, v in col(VTP).items() if v == 1 and not 1002 <= k[-1] <= 1005})
        for v in vlans:
            if not port_if:
                port_if.update({k: x for k, x in nums(BRIDGE + (1, 4, 1, 2), "%s@%d" % (comm, v)).items() if x})
            port_if.update(nums(BRIDGE + (1, 4, 1, 2), "%s@%d" % (comm, v)))
            read_fdb("%s@%d" % (comm, v), v)
            read_stp("%s@%d" % (comm, v), v)
    for i in {p for p, _ in d["fdb"].values()} - set(d["ifs"]):        # porta usata ma non descritta: si vede lo stesso
        d["ifs"][i] = dict(descr="", name="", alias="", type=0, speed=0, oper=1, admin=1, mac=None)
    vlan_config(d, col, bridge_if)
    d["bports"] = {i: p for p, i in port_if.items()} or {i: i for i in d["stp"]}
    for i in bundled(lag, d["stp"]):
        for k in ("stp", "desig", "stp_vlans"):
            d[k].pop(i, None)
    for p, v in nums(QBRIDGE + (4, 5, 1, 1)).items():
        d["pvid"][to_if(p)] = v
    fix_vlans(d)

    d["switch"] = bool(d["fdb"]) or bool(port_if and d["bridge"]) or (
        len(phys) >= 5 and bool(d["services"] & 2 or re.search(r"switch", d["descr"], re.I)))
    d["macs"] = sorted({m for m in [d["bridge"]] + [f["mac"] for f in d["ifs"].values()] if good_mac(m)})
    return d


def whole_ports(net, ip, comm, cols, by_if):
    """Completa l'elenco delle porte: uno switch occupato puo' fermarsi a meta' di una colonna, e le porte che mancano non
    si vedrebbero sul frontale. Restituisce quante porte restano senza tipo o stato."""
    must = dict(descr=2, type=3, oper=8, admin=7)
    fit = lambda n, v: {i: x for i, x in v.items() if n == "descr" or isinstance(x, int)}
    every = lambda: set().union(*(cols[n] for n in must))
    gaps = lambda: {n: every() - set(cols[n]) for n in must}
    if not every():
        return 0
    total = net.get(ip, comm, IFT[:-2] + (1, 0))
    for _ in range(2):
        few = isinstance(total, int) and len(every()) < total
        todo = [n for n, m in gaps().items() if m or few and n == "descr"]
        before = sum(len(cols[n]) for n in must)
        for n in todo:
            cols[n].update(fit(n, by_if(IFT + (must[n],))))
        if sum(len(cols[n]) for n in must) == before:
            break                                     # rileggere non aggiunge nulla
    misses = 0
    for n, m in gaps().items():
        for i in sorted(m)[:128]:
            if misses >= 3:
                break
            v = fit(n, {i: net.get(ip, comm, IFT + (must[n], i))}) if misses < 3 else {}
            if v.get(i) is None:
                misses += 1
            else:
                cols[n].update(v)
                misses = 0
    if cols["name"]:                                  # colonna facoltativa: si rilegge solo se e' a meta'
        if every() - set(cols["name"]):
            cols["name"].update(by_if(IFX + (1,)))
    return len(gaps()["type"] | gaps()["oper"])


def brief(net, ip, comm):
    """Scheda sintetica di un apparato SNMP, per l'elenco da cui scegliere gli switch."""
    s = {k[0]: v for k, v in net.walk(ip, comm, SYS) if len(k) == 2}
    mac, ports = mac_of(net.get(ip, comm, BRIDGE + (1, 1, 0))), net.get(ip, comm, BRIDGE + (1, 2, 0))
    table = any(net.walk(ip, comm, b, 1) for b in (QBRIDGE + (2, 2, 1, 2), BRIDGE + (4, 3, 1, 2)))
    if not table and tuple(s.get(2) if isinstance(s.get(2), tuple) else ())[:7] == O("1.3.6.1.4.1.9"):         # Cisco: tabella divisa per VLAN
        table = any(net.walk(ip, "%s@%d" % (comm, k[-1]), BRIDGE + (4, 3, 1, 2), 1)
                    for k, v in net.walk(ip, comm, VTP)[:60] if v == 1)
    ports = ports if isinstance(ports, int) else 0
    if not ports and mac:
        ports = len(net.walk(ip, comm, BRIDGE + (1, 4, 1, 2)))
    descr, services = text(s.get(1)), s.get(7) if isinstance(s.get(7), int) else 0
    switch = table or ports >= 2 and bool(services & 2 or re.search(r"switch", descr, re.I))
    return dict(ip=ip, name=label(s.get(5)), descr=descr[:200], location=text(s.get(6)), ports=ports,
                mac=mac if good_mac(mac) else "", table=table, switch=switch)


def port_list(v):
    """PortList SNMP: un bit per ogni porta di bridge, a partire dalla 1."""
    return [i * 8 + b + 1 for i, x in enumerate(v) for b in range(8) if x & (0x80 >> b)] if isinstance(v, bytes) else []


def ranges(nums):
    """[1, 2, 3, 7] -> "1-3, 7" """
    out = []
    for n in sorted(set(nums)):
        if out and n == out[-1][1] + 1:
            out[-1][1] = n
        else:
            out.append([n, n])
    return ", ".join(str(a) if a == b else "%d%s%d" % (a, ", " if b == a + 1 else "-", b) for a, b in out)


def vlan_config(d, col, to_port):
    """VLAN configurate su ogni porta: d["untag"], d["tag"] = {ifIndex: [vlan]}, d["vnames"] = {vlan: nome}."""
    d["untag"], d["tag"], d["vnames"] = {}, {}, {}
    egress = {k[-1]: v for k, v in col(QBRIDGE + (4, 3, 1, 2)).items() if k}
    if egress:
        plain = {k[-1]: v for k, v in col(QBRIDGE + (4, 3, 1, 4)).items() if k}
    else:                                             # nessuna tabella statica: si usa lo stato corrente
        egress = {k[-1]: v for k, v in col(QBRIDGE + (4, 2, 1, 4)).items() if k}
        plain = {k[-1]: v for k, v in col(QBRIDGE + (4, 2, 1, 5)).items() if k} if egress else {}
    if egress:
        d["vnames"] = {k[-1]: label(v) for k, v in col(QBRIDGE + (4, 3, 1, 1)).items() if k and label(v)}
        for vid, bits in egress.items():
            free = set(port_list(plain.get(vid)))
            for p in port_list(bits):
                i = to_port(p)
                if i in d["ifs"]:
                    d["untag" if p in free else "tag"].setdefault(i, []).append(vid)
        return
    if tuple(d["oid"][:7] if isinstance(d["oid"], tuple) else ()) != O("1.3.6.1.4.1.9"):
        return
    alive = {k[-1] for k, v in col(VTP).items() if v == 1 and not 1002 <= k[-1] <= 1005}
    d["vnames"] = {k[-1]: label(v) for k, v in col(VTP[:-1] + (4,)).items() if k and k[-1] in alive and label(v)}
    trunk = VTP[:-4] + (6, 1, 1)                      # vlanTrunkPortEntry
    for k, v in col(O("1.3.6.1.4.1.9.9.68.1.2.2.1.2")).items():
        if k and isinstance(v, int) and v:
            d["untag"][k[-1]] = [v]
    active = [k[-1] for k, v in col(trunk + (14,)).items() if k and v == 1]
    if active:
        native = {k[-1]: v for k, v in col(trunk + (5,)).items() if k and isinstance(v, int)}
        maps = [{k[-1]: v for k, v in col(trunk + (c,)).items() if k} for c in (4, 17, 18, 19)]
        for i in active:                              # quattro tabelle da 1024 VLAN; il primo bit e' la VLAN 0
            on = {q * 1024 + b - 1 for q, m in enumerate(maps) for b in port_list(m.get(i))} & alive
            nat = native.get(i)
            d["untag"][i] = [nat] if nat else []
            d["tag"][i] = sorted(on - {nat})


def fix_vlans(d):
    """Alcuni switch (HP 1820) mandano le porte tagged al posto delle untagged. Lo rivela il PVID, che di norma e' l'unica
    VLAN untagged della porta: se torna solo scambiando i due elenchi, si scambiano."""
    tag, untag = d["tag"], d["untag"]
    ports = [i for i in set(tag) | set(untag) if d["pvid"].get(i)]
    right = [i for i in ports if untag.get(i) == [d["pvid"][i]]]
    wrong = [i for i in ports if tag.get(i) == [d["pvid"][i]]]
    if len(wrong) >= 3 and len(wrong) > 4 * len(right):           # tutto lo switch
        d["tag"], d["untag"] = untag, tag
        return
    for i in wrong:                                               # solo i trunk, dove non c'e' dubbio
        if len(untag.get(i, ())) > 1:
            tag[i], untag[i] = untag[i], tag[i]


def hardware(net, ip, comm):
    """Inventario ENTITY-MIB: unita' dello stack e moduli del telaio, con modello e numero di serie."""
    def col(c):
        return {k[-1]: v for k, v in net.walk(ip, comm, ENT + (c,), 4000) if k}
    cls = col(5)                                       # 3 telaio, 9 modulo, 11 stack
    want = [i for i, v in sorted(cls.items()) if v in (3, 9)]
    if not want:
        return dict(stack=False, units=[], modules=[])
    descr, pos, name, serial, model = (col(c) for c in (2, 6, 7, 11, 13))
    units, modules = [], []
    for i in want:
        e = dict(name=label(name.get(i)), descr=text(descr.get(i)), model=text(model.get(i)), serial=text(serial.get(i)))
        if cls[i] == 3:
            n = re.search(r"(\d+)$", e["name"])
            e["pos"] = int(n.group(1)) if n else pos.get(i)
            units.append(e)
        elif e["model"] or e["serial"]:
            modules.append(e)
    places = [u["pos"] for u in units]
    if len(set(places)) < len(places) or not all(isinstance(x, int) and 0 <= x < 100 for x in places):
        for k, u in enumerate(units):
            u["pos"] = k + 1
    return dict(stack=len(units) > 1, units=units[:16], modules=modules[:40])


LOGICAL_TYPES = {24, 53, 131, 135, 136, 142, 150, 209}       # loopback, virtuali, tunnel, VLAN, bridge
LOGICAL_NAME = re.compile(r"vlan|loop|null|cpu|tunnel|^br(idge|[-_\d]|$)|^lo\d*$|^(gre|eoip|l2tp|pptp|sstp|ovpn|ppp|wireguard|wg|vxlan|irb|svi)", re.I)


def logical_ifs(d, over):
    """Interfacce che non sono porte: {ifIndex: porta fisica su cui poggiano, oppure None}."""
    ifs, out = d["ifs"], {}
    for i, f in ifs.items():
        if f["type"] in LOGICAL_TYPES or f["type"] != 161 and LOGICAL_NAME.search(f["name"] or f["descr"]):
            out[i] = None
    if "routeros" in d["descr"].lower():               # una VLAN MikroTik ha un nome libero ma il MAC della porta madre
        std = re.compile(r"^(ether|sfp|qsfp|combo|wlan|wifi|cap)", re.I)
        mine = {f["mac"] for f in ifs.values() if f["mac"] and std.search(f["descr"] or f["name"])}
        for i, f in ifs.items():
            if f["mac"] in mine and f["type"] not in (6, 71, 161) and not std.search(f["descr"] or f["name"]):
                out[i] = None
    for i in out:
        found, todo, seen = set(), [i], set()
        while todo:
            x = todo.pop()
            for y in over.get(x, ()):
                if y not in seen and y in ifs:
                    seen.add(y)
                    if y in out:
                        todo.append(y)
                    else:
                        found.add(d["lag"].get(y, y))
        out[i] = found.pop() if len(found) == 1 else None
    return out


def bridge_peer(ident, port):
    """Chi c'e' dall'altra parte secondo Spanning Tree: (MAC dello switch, numero della sua porta)."""
    m = mac_of(ident[2:]) if isinstance(ident, bytes) and len(ident) == 8 else None
    n = int.from_bytes(port, "big") & 0x0FFF if isinstance(port, bytes) and len(port) == 2 else None
    return (m, n) if good_mac(m) else None


def own_ids(peers, macs):
    """{porta: numero} con cui lo switch chiama le proprie porte in Spanning Tree. Sui MikroTik puo' essere diverso dal
    numero SNMP. Lo dicono le porte attive di cui lo switch stesso e' il riferimento; numeri ripetuti non valgono."""
    ids = {k: e[1] for k, e in peers.items() if e and e[0] in macs and e[1]}
    return ids if len(set(ids.values())) == len(ids) else {}


def echo_port(peer, macs, port, pairs=()):
    """La porta bloccata indica se stessa come altro capo. Succede per qualche decina di secondi a ogni collegamento,
    finche' Spanning Tree non la apre; se dura, dietro quella porta c'e' probabilmente un anello."""
    if not peer or peer[0] not in macs:
        return False
    if any(a != b for a, b in pairs):                 # numerazioni diverse: e' lei se quel numero non e' di un'altra
        return all(b != peer[1] for _, b in pairs)
    return peer[1] == port


# ============================================================ calcolo della topologia

class Groups:
    """Union-find: ogni gruppo e' un segmento fisico di cavo."""

    def __init__(self):
        self.p = {}

    def find(self, x):
        self.p.setdefault(x, x)
        while self.p[x] != x:
            self.p[x] = self.p[self.p[x]]
            x = self.p[x]
        return x

    def join(self, a, b):
        self.p[self.find(a)] = self.find(b)

    def sets(self):
        g = collections.defaultdict(list)
        for x in self.p:
            g[self.find(x)].append(x)
        return g.values()


def same_table(d, o):
    """Stessi MAC sulle stesse porte."""
    x, y = set(d["fdb"].items()), set(o["fdb"].items())
    return len(x | y) >= 5 and len(x & y) >= 0.8 * len(x | y)


def merge_devices(devs):
    """Lo stesso apparato puo' rispondere su piu' indirizzi IP: lo teniamo una volta sola.
    Il solo MAC di bridge uguale non basta: alcuni modelli lo riportano identico su ogni esemplare."""
    out = []
    for d in devs:
        for o in out:
            if d["name"] != o["name"]:
                continue
            bridge = d["bridge"] and d["bridge"] == o["bridge"]
            one, both = d["ip"] in o["ips"] or o["ip"] in d["ips"], d["ip"] in o["ips"] and o["ip"] in d["ips"]
            if both or bridge and (one or same_table(d, o)):
                o["ips"] = list(dict.fromkeys(o["ips"] + d["ips"]))
                o["arp"].update(d["arp"])
                break
        else:
            out.append(d)
    count = collections.Counter(m for d in out for m in set(d["macs"]))
    for d in out:                                     # un MAC dichiarato da piu' apparati non identifica nessuno
        d["macs"] = [m for m in d["macs"] if count[m] == 1]
        if d["bridge"] and count[d["bridge"]] > 1:
            d["bridge"] = None
    return out


def build_topology(devs, arp, alive, names, scanner_ip=None, scanner_mac=None, others=None, skip=(), doubts=None):
    """
    devs   dispositivi SNMP raccolti     arp    {ip: mac}
    alive  ip che rispondono             names  {ip: nome}
    others {mac: scheda} degli switch trovati ma non selezionati, solo per dare loro un nome
    skip   MAC che una seconda lettura ha smentito come "in mezzo" fra due switch
    doubts se e' una lista, vi si aggiungono i casi da confermare con una seconda lettura
    Restituisce (nodi, collegamenti). I collegamenti derivano soltanto dalla tabella switch / MAC / porta.
    """
    devs = merge_devices(devs)
    for d in devs:
        for k in ("logical", "stp", "stp_vlans", "bports", "desig", "stpid", "tag", "untag", "vnames"):
            d.setdefault(k, {})
    nodes, links, by_mac = {}, [], {}
    ip_mac = dict(arp)

    for d in devs:
        if not d["macs"] and d["ip"] in ip_mac:
            d["macs"] = [ip_mac[d["ip"]]]
        extra = [ip_mac[i] for i in d["ips"] if i in ip_mac]
        own = list(dict.fromkeys(d["macs"] + extra))
        d["own"] = set(own)
        d["id"] = d["bridge"] or (own[0] if own else "ip:" + d["ip"])
        while d["id"] in nodes:
            d["id"] += "+"
        low = d["descr"].lower()
        kind = "switch" if d["switch"] else "router" if d["services"] & 4 and not d["services"] & 64 \
            else "printer" if re.search(r"print|laserjet|jetdirect|kyocera|brother|lexmark|ricoh", low) else "host"
        heard = collections.defaultdict(set)          # VLAN viste passare, dalla tabella MAC
        for p, v in d["fdb"].values():
            if v:
                heard[p].add(v)
        busy = {p for p, v in d["fdb"].values()}
        ports = [dict(i=i, name=f["name"] or f["descr"] or str(i), descr=f["descr"], alias=f["alias"], quiet=i not in busy,
                      type=f["type"], speed=f["speed"], oper=f["oper"], admin=f["admin"],
                      pvid=d["pvid"].get(i), lag=d["lag"].get(i), logical=i in d["logical"],
                      stp=d["stp"].get(i), bp=d["bports"].get(i), sp=d["stpid"].get(i), stpv=d["stp_vlans"].get(i),
                      untag=ranges(d["untag"].get(i, ())), tag=ranges(d["tag"].get(i, ())),
                      heard=ranges(heard.get(i, ()))) for i, f in sorted(d["ifs"].items())]
        nodes[d["id"]] = dict(id=d["id"], type=kind, name=d["name"] or names.get(d["ip"], ""), ip=d["ip"],
                              ips=d["ips"], macs=own, descr=d["descr"], location=d["location"],
                              snmp=True, community=d["community"], ports=ports, hw=d.get("hw"),
                              vlans=d["vnames"], vlancfg=bool(d["tag"] or d["untag"]))
        for m in own:
            by_mac.setdefault(m, d["id"])
    dev = {d["id"]: d for d in devs}
    sw = {i: d for i, d in dev.items() if d["switch"]}

    mac_ips = collections.defaultdict(list)
    for i, m in ip_mac.items():
        mac_ips[m].append(i)

    def host_node(mac):
        if mac in by_mac:
            return by_mac[mac]
        ips = sorted(mac_ips.get(mac, []), key=lambda x: (x not in alive, ipaddress.ip_address(x)))
        nm = next((names[i] for i in ips if names.get(i)), "")
        nodes[mac] = dict(id=mac, type="host", name=nm, ip=ips[0] if ips else "", ips=ips, macs=[mac],
                          descr="", location="", snmp=False, ports=[])
        o = (others or {}).get(mac)
        if o:
            nodes[mac].update(type="switch", name=o["name"] or nm, ip=o["ip"], ips=[o["ip"]], descr=o["descr"])
        by_mac[mac] = mac
        return mac

    # --- 1. quale porta di A vede lo switch B
    seen, ports_to = {a: {} for a in sw}, {}
    spread = collections.Counter(m for d in sw.values() for m in d["fdb"] if by_mac.get(m) in sw)
    for a, da in sw.items():
        votes, known, via = collections.defaultdict(collections.Counter), {}, collections.defaultdict(set)
        for m, (p, _) in da["fdb"].items():
            b = by_mac.get(m)
            if b in sw and b != a:
                # il MAC base e quello dell'IP di gestione contano piu' di quelli delle singole porte
                votes[b][p] += 3 if m == sw[b]["bridge"] or m == ip_mac.get(sw[b]["ip"]) else 1
                via[p].add(b)
                known[b, p] = max(known.get((b, p), (False, 0, False)),
                                  (m == sw[b].get("mgmt"), spread[m], m == ip_mac.get(sw[b]["ip"])))
        for b, c in votes.items():
            # Due switch possono avere un cavo per ogni rete (bridge o VLAN separati) e vedersi quindi su piu' porte.
            # Per l'albero vale la rete di gestione, comune a tutti: la porta del MAC di gestione dichiarato da B, altrimenti
            # del suo MAC visto da piu' switch (l'ARP puo' mancare o indicarne un altro); a parita', quella da cui si
            # vedono piu' switch. Mescolare le reti collegherebbe porte che non stanno sullo stesso cavo.
            seen[a][b] = max(sorted(c), key=lambda p: (known[b, p], len(via[p]), c[p]))
        ports_to[a] = {b: set(c) for b, c in votes.items()}

    # --- 2. radice: il MAC visto da piu' switch (di norma il PC che esegue la scansione)
    count = collections.Counter(m for d in sw.values() for m in set(d["fdb"]) | d["own"])
    root = None
    if count:
        best = max(count.values())
        smac = ip_mac.get(scanner_ip) or scanner_mac
        # Se il PC sta in una rete separata, qualche switch lo vede da un cavo che porta a un altro switch ma non e'
        # quello della rete di gestione: in quel caso, e solo in quello, il riferimento e' un altro MAC.
        aside = {(a, p) for a in sw for c in ports_to[a].values() for p in c} - {(a, p) for a in sw for p in seen[a].values()}
        apart = {m for a, d in sw.items() for m, (p, _) in d["fdb"].items() if (a, p) in aside}
        root = smac if count.get(smac, 0) >= 0.6 * best and smac not in apart else \
            max(sorted(count), key=lambda m: (m not in apart, count[m]))
    up = {}
    for a, d in sw.items():
        if root in d["own"]:
            up[a] = None
        elif root in d["fdb"]:
            up[a] = d["fdb"][root][0]
        elif seen[a]:
            up[a] = collections.Counter(seen[a].values()).most_common(1)[0][0]
        else:
            up[a] = None
    # Se A non conosce il MAC di B (gestione su un'altra VLAN, per esempio) lo si riconosce dai dispositivi:
    # quelli che B ha su porte diverse, A li vede tutti dietro una porta sola.
    guess = []
    for b, db in sw.items():
        below = {m: p for m, (p, _) in db["fdb"].items() if p != up[b] and by_mac.get(m) not in sw}
        if up[b] is None and root not in db["own"] or len(set(below.values())) < 2:
            continue
        for a, da in sw.items():
            if a == b or b in seen[a] or seen[b].get(a) not in (None, up[b]):
                continue
            both = [m for m in below if m in da["fdb"]]
            if len({below[m] for m in both}) < 2:
                continue
            p, k = collections.Counter(da["fdb"][m][0] for m in both).most_common(1)[0]
            if k >= 0.9 * len(both):
                guess.append((a, b, p))
    for a, b, p in guess:
        seen[a][b] = p
    above = {b: {a for a in sw if a != b and b in seen[a] and seen[a][b] != up[a]} for b in sw}

    def toward(c, x):
        """Porta dello switch c che porta verso l'apparato x."""
        if c not in sw or c == x:
            return None
        if x in seen[c]:
            return seen[c][x]
        if x in sw:
            return up[c] if x in above[c] else None
        v = collections.Counter(sw[c]["fdb"][m][0] for m in dev[x]["own"] if m in sw[c]["fdb"])
        return v.most_common(1)[0][0] if v else None

    def real_port(x, i):
        """Porta fisica corrispondente a i; None se e' un'interfaccia logica di cui non si conosce la porta."""
        return dev[x]["logical"][i] if i in dev[x]["logical"] else i

    # --- 3. albero degli switch: B sta sotto lo switch piu' vicino fra quelli che lo vedono "verso il basso"
    seg, tree, cables = Groups(), Groups(), []
    for b in sorted(sw, key=lambda x: (len(above[x]), x)):
        if not above[b]:
            continue
        a = max(sorted(above[b]), key=lambda x: len(above[x] & above[b]))
        if tree.find(a) == tree.find(b):
            continue
        tree.join(a, b)
        there = ("p", b, up[b]) if up[b] is not None else ("x", b, a, seen[a][b])
        seg.join(("p", a, seen[a][b]), there)
        if there[0] == "p":
            cables.append((a, seen[a][b], b, up[b]))

    # Piu' switch in cima: fra loro c'e' solo qualcosa che non stiamo leggendo (uno switch non scelto o non gestito),
    # quindi si incontrano dalla porta che porta verso la radice. Vale solo se
    # il MAC di gestione di ciascuno e' noto (altrimenti uno potrebbe stare sopra l'altro senza che si veda) e se non
    # vedono entrambi verso il basso gli stessi dispositivi. Nel dubbio si lasciano separati, invece di indovinare.
    visible = {m for d in sw.values() for m in d["fdb"]}
    tops = [a for a in sorted(sw) if not above[a] and up[a] is not None and root in sw[a]["fdb"]]
    down = {a: {m for m, (p, _) in sw[a]["fdb"].items() if p != up[a]} for a in tops}
    sure = {a: sw[a]["ip"] in ip_mac or bool(sw[a]["own"] & visible) for a in tops}
    for k, a in enumerate(tops):
        for b in tops[k + 1:]:
            if sure[a] and sure[b] and not down[a] & down[b] and tree.find(a) != tree.find(b):
                tree.join(a, b)
                seg.join(("p", a, up[a]), ("p", b, up[b]))

    # Secondi cavi fra due switch, per una rete separata: ognuno vede l'altro anche su una porta che l'albero non usa.
    # Il cavo e' diretto se da quelle due porte non si vede lo stesso apparato (altrimenti in mezzo c'e' altro).
    second = []
    used = {a: set(seen[a].values()) | {up[a]} - {None} for a in sw}
    behind = collections.defaultdict(set)
    for a, d in sw.items():
        for m, (p, _) in d["fdb"].items():
            behind[a, p].add(m)
    for k, a in enumerate(sorted(sw)):
        for b in sorted(sw)[k + 1:]:
            pa, pb = ([p for p in ports_to[x].get(y, ()) if p not in used[x] and sw[x]["lag"].get(p) not in used[x]]
                      for x, y in ((a, b), (b, a)))
            if len(pa) != 1 or len(pb) != 1:
                continue
            x, y = behind[a, pa[0]], behind[b, pb[0]]
            if {by_mac.get(m) for m in x} & {by_mac.get(m) for m in y} & (set(sw) - {a, b}) or \
                    len(x & y) > max(1, 0.1 * min(len(x), len(y))):
                continue
            if tree.find(a) != tree.find(b):
                tree.join(a, b)
                seg.join(("p", a, pa[0]), ("p", b, pb[0]))
            else:
                second.append((a, pa[0], b, pb[0]))

    # --- 4. dispositivi finali: la porta di accesso che li vede
    trunk = {(a, p) for a in sw for p in seen[a].values()} | {e for a, p, b, q in second for e in ((a, p), (b, q))}
    for x in list(seg.p):
        if x[0] == "p" and x[1] in sw:
            trunk.add((x[1], x[2]))
    load = collections.Counter((a, p) for a, d in sw.items() for p, _ in d["fdb"].values())
    where = collections.defaultdict(list)
    for a, d in sw.items():
        for m, (p, v) in d["fdb"].items():
            if by_mac.get(m) not in sw:
                where[m].append((a, p, v))
    vlan_of, late = {}, []
    for m, cand in sorted(where.items()):
        nid = host_node(m)
        access = [c for c in cand if (c[0], c[1]) not in trunk]
        if access:
            a, p, v = min(access, key=lambda c: (load[c[0], c[1]], c[0]))
            seg.join(("p", a, p), ("h", nid, a, p))
            vlan_of.setdefault(nid, v)
        else:
            down = [c for c in cand if c[1] != up[c[0]]] or cand
            late.append((nid, max(down, key=lambda c: (len(above[c[0]]), c[0]))))

    # Dispositivi visti su una porta che porta a un altro switch, ma che quello switch non ha sotto di se': stanno in
    # mezzo, quindi fra i due c'e' un apparato che non leggiamo. Lo si afferma solo con una prova: quello
    # switch li vede verso l'alto (le voci mancanti possono essere semplicemente scadute).
    # Non fanno testo gli apparati che si spostano (veicoli, terminali e telefoni in Wi-Fi): gli switch li ricordano
    # in posti diversi, e per un po' sembrano stare in mezzo. Si riconoscono perche' risultano in piu' punti insieme.
    spots = collections.defaultdict(set)
    for m, cand in where.items():
        spots[m] = {(a, p) for a, p, _ in cand if (a, p) not in trunk}
    for a, p, b, q in cables:
        for m in sw[a]["fdb"].keys() & sw[b]["fdb"].keys():
            if m in where:
                to_b, to_a = sw[a]["fdb"][m][0] == p, sw[b]["fdb"][m][0] == q
                if to_b == to_a:                  # ognuno indica l'altro, oppure nessuno dei due
                    spots[m].add((a, p, b, q, to_b))
                    if not to_b:
                        spots[m].add((b, q))
    moving = {m for m, x in spots.items() if len(x) > 1}
    kind, total = collections.Counter(m[:8] for m in moving), collections.Counter(m[:8] for m in where)
    mobile = {k for k, n in kind.items() if n >= 3 and n >= 0.2 * total[k]}      # stesso modello: si muovono anche gli altri
    # vale anche per la VLAN: se e' popolata da apparati mobili, chi ci sta dentro non e' una prova affidabile
    vl_all, vl_mov = collections.Counter(), collections.Counter()
    for m, cand in where.items():
        for a, _, v in cand:
            if v is not None:
                vl_all[a, v] += 1
                vl_mov[a, v] += m in moving
    busy = {k for k, n in vl_mov.items() if n >= 5 and n >= 0.2 * vl_all[k]}
    # e se lo e' in buona parte della rete, vale anche sugli switch dove se ne vedono meno
    n_busy, n_all = (collections.Counter(v for _, v in x) for x in (busy, vl_all))
    restless = {v for v, n in n_busy.items() if n >= 3 and n >= 0.3 * n_all[v]}
    drift = {m for m, cand in where.items() if any((a, v) in busy or v in restless for a, _, v in cand)}
    between = collections.defaultdict(list)
    for nid, (a, p, v) in late:
        if p != up[a] and (nodes[nid]["type"] == "switch" or not any(
                m in moving or m in drift or m in skip or m[:8] in mobile for m in nodes[nid]["macs"])):
            between[a, p].append(nid)
    for (a, p), ids in between.items():
        kids = [e for e in list(seg.p) if e[0] == "p" and e[1] != a and seg.find(e) == seg.find(("p", a, p))]
        sure = [i for i in ids if any(sw[b]["fdb"].get(m, (None,))[0] == q for _, b, q in kids for m in nodes[i]["macs"])]
        known = any(nodes[i]["type"] == "switch" for i in ids)
        if known or len(sure) >= 2:
            if doubts is not None and not known:
                doubts.append(dict(ends=[(sw[a]["ip"], p)] + [(sw[b]["ip"], q) for _, b, q in kids],
                                   macs={m for i in ids for m in nodes[i]["macs"]}))
            for i in ids:
                seg.join(("p", a, p), ("h", i, a, p))
                vlan_of.setdefault(i, next(v for n, (_, _, v) in late if n == i))
    # --- 5. dai segmenti ai collegamenti
    centre = {}
    for members in seg.sets():
        ends = sorted(set(members), key=str)
        for x in {e[1] for e in ends if e[0] == "p"}:       # un apparato sta su un segmento con una porta sola
            mine = [e for e in ends if e[0] == "p" and e[1] == x]
            if len(mine) > 1:
                peers = [toward(x, e[1]) for e in ends if e[1] != x and e[1] in dev]
                keep = next((e for e in mine if e[2] in peers), None) or \
                    next((e for e in mine if real_port(x, e[2]) is not None), mine[0])
                ends = [e for e in ends if e not in mine or e == keep]
        known = {e[1] for e in ends if e[0] == "p"}
        ends = [e for e in ends if e[0] != "x" or e[1] not in known]     # porta gia' nota: niente doppioni
        if len(ends) < 2:
            continue
        ids = {e[1] for e in ends}
        if len(ids) < 2:
            continue

        def end(e):
            return e[1], e[2] if e[0] == "p" else None
        if len(ends) == 2:
            (a, ap), (b, bp) = end(ends[0]), end(ends[1])
            links.append(dict(a=a, ap=ap, b=b, bp=bp, via="mac", approx=False))
            continue
        anchor = next(e for e in ends if e[0] == "p")
        for e in ends:                            # ancora stabile: lo switch piu' vicino alla radice
            if e[0] == "p" and e[1] in sw and (anchor[1] not in sw or len(above[e[1]]) < len(above[anchor[1]])):
                anchor = e
        # se in quel punto c'e' un solo switch trovato ma non scelto, e' lui a collegare gli altri
        spare = [e[1] for e in ends if e[0] == "h" and nodes[e[1]]["type"] == "switch"]
        mid = spare[0] if len(spare) == 1 else "hub:%s:%s" % (anchor[1], anchor[2])
        if mid not in nodes:
            nodes[mid] = dict(id=mid, type="hub", name="Switch non gestito", ip="", ips=[], macs=[],
                              descr="Dedotto: su questa porta ci sono piu' dispositivi. Puo' essere uno switch "
                                    "senza SNMP, un access point, un telefono con un PC o un host con macchine virtuali.",
                              location="", snmp=False, ports=[])
        for e in ends:
            if e[0] == "p":
                centre[e[1], e[2]] = mid
            n, p = end(e)
            if n != mid:
                links.append(dict(a=n, ap=p, b=mid, bp=None, via="mac", approx=False))
    # switch che risponde ma non fornisce la tabella MAC: cio' che sta oltre la porta va dietro di lui
    for l in links:
        for a, p, b in ((l["a"], l["ap"], l["b"]), (l["b"], l["bp"], l["a"])):
            if a in sw and b in sw and p is not None and sw[a]["fdb"] and not sw[b]["fdb"]:
                centre.setdefault((a, p), b)
    done = {x for l in links for x in (l["a"], l["b"])}
    for nid, (a, p, v) in late:
        if nid in done:
            continue
        done.add(nid)
        vlan_of.setdefault(nid, v)
        c = centre.get((a, p))
        links.append(dict(a=c or a, ap=None if c else p, b=nid, bp=None, via="mac", approx=not c or c in sw))
    links += [dict(a=a, ap=p, b=b, bp=q, via="mac", approx=False, second=True) for a, p, b, q in second]
    uniq = {}
    for l in links:
        k = tuple(sorted([(l["a"], str(l["ap"])), (l["b"], str(l["bp"]))]))
        uniq.setdefault(k, l)
    links = list(uniq.values())
    for l in links:                               # mai mostrare una VLAN come se fosse una porta
        for x, q in (("a", "ap"), ("b", "bp")):
            if l[x] in dev and l[q] is not None:
                l[q] = real_port(l[x], l[q])

    if len(sw) > 1:                               # la sua posizione non e' verificabile con la sola tabella
        for a in sw:
            if sw[a]["ip"] not in ip_mac and not sw[a]["own"] & visible:
                nodes[a]["doubt"] = True
    for nid, v in vlan_of.items():
        nodes[nid]["vlan"] = v
    for a, d in sw.items():
        set_peers(nodes, nodes[a], d["desig"], links)
    for n in nodes.values():
        if scanner_ip and scanner_ip in n["ips"]:
            n["me"] = True
    return nodes, links


def join_ports(nodes, links, gid, mine):
    """Riunisce nel nodo gid i nodi "mine", altre interfacce dello stesso apparato: un cavo per ogni porta di switch."""
    for l in links:
        for x in ("a", "b"):
            if l[x] in mine:
                l[x], l["gw"] = gid, True
    for i in mine:
        del nodes[i]
    # piu' interfacce sulla stessa porta fanno sembrare che ci sia in mezzo uno switch non gestito: se non c'e' altro, si toglie
    for h in [i for i, n in nodes.items() if n["type"] == "hub"]:
        near = [l for l in links if h in (l["a"], l["b"])]
        ends = {(l["b"], l["bp"]) if l["a"] == h else (l["a"], l["ap"]) for l in near}
        rest = [e for e in ends if e[0] != gid]
        if len(rest) == 1 and len(ends) > 1:
            links[:] = [l for l in links if l not in near] + [dict(a=rest[0][0], ap=rest[0][1], b=gid, bp=None, via="mac",
                                                                  approx=False, gw=any(l.get("gw") for l in near))]
            del nodes[h]
    # un cavo per porta; per primo quello del MAC principale
    uniq = {}
    for l in sorted((l for l in links if gid in (l["a"], l["b"])), key=lambda l: bool(l.get("gw"))):
        o = (l["b"], l["bp"]) if l["a"] == gid else (l["a"], l["ap"])
        if o[0] != gid:
            uniq.setdefault(o, dict(l, gw=True))
    links[:] = list(uniq.values()) + [l for l in links if gid not in (l["a"], l["b"])]


def port_vlans(nodes, links, gid):
    """VLAN viste passare sulle porte di switch a cui e' collegato un nodo."""
    out = set()
    for l in links:
        if gid in (l["a"], l["b"]):
            o, p = (l["b"], l["bp"]) if l["a"] == gid else (l["a"], l["ap"])
            for q in nodes[o].get("ports", ()):
                if q["i"] == p:
                    for a, b in re.findall(r"(\d+)(?:-(\d+))?", q["heard"]):
                        out.update(range(int(a), int(b or a) + 1))
    return out


def quiet_ports(nodes, links, gid, spare):
    """
    Il gateway in stand-by puo' tacere su qualche porta, e allora nessuno switch ne vede il MAC. Le due unita' sono cablate
    uguali: per ogni porta di quello attivo senza la gemella si cercano le porte accese, senza MAC e con le stesse VLAN.
    Se sono tante quante ne mancano si collegano come probabili (guess), altrimenti restano solo elencate (maybe).
    Fra piu' candidate vale quella con lo stesso numero (3/22 e 1/22), ma solo se almeno due coppie gia' viste fra quelle
    stesse unita' o switch seguono la regola (same).
    """
    port = lambda s, i: next((p for p in nodes[s].get("ports", ()) if p["i"] == i), None)
    real = lambda p: p and p["type"] in (6, 117, 62, 69) and not p["logical"] and not p["lag"]
    vlans = lambda p: (p["untag"], p["tag"]) if p["untag"] or p["tag"] else (str(p["pvid"] or ""), "")
    taken, use, at = set(), {gid: [], spare: []}, {gid: [], spare: []}

    def spot(s, i):                                   # "3/22" -> (switch e "3/", 22)
        x = re.match(r"(.*?)(\d+)$", port(s, i)["name"])
        return ((s, x.group(1)), int(x.group(2))) if x else ((s, i), None)
    for l in links:
        for me, s, i in ((l["b"], l["a"], l["ap"]), (l["a"], l["b"], l["bp"])):
            taken.add((s, i))
            if me in use and nodes[s]["snmp"] and real(port(s, i)):
                use[me].append((s, vlans(port(s, i))))
                at[me].append((spot(s, i), vlans(port(s, i))))
    miss = collections.Counter(v for s, v in use[gid] if any(v))
    miss.subtract(v for s, v in use[spare])
    where = sorted({s for u in use.values() for s, v in u})
    pairs = collections.Counter((a[0], b[0]) for a, v in at[gid] for b, w in at[spare]
                                if v == w and any(v) and a[0] != b[0] and a[1] is not None and a[1] == b[1])
    twins = [k for k, n in pairs.items() if n >= 2]
    maybe = []
    for v, n in sorted(miss.items()):
        if n < 1:
            continue
        found = [(s, p["i"]) for s in where for p in nodes[s]["ports"] if real(p) and p["quiet"] and p["oper"] == 1 and
                 p["admin"] != 2 and p["stp"] != 2 and (s, p["i"]) not in taken and vlans(p) == v]
        alike = [f for f in found if any(w == v and (a[0], spot(*f)[0]) in twins and a[1] == spot(*f)[1] for a, w in at[gid])]
        same = len(found) > n and len(alike) == n
        if same or len(found) == n:
            links += [dict(a=s, ap=i, b=spare, bp=None, via="mac", approx=False, gw=True, guess=True, same=same)
                      for s, i in (alike if same else found)]
        else:
            maybe.append(dict(vlan=" + ".join(x for x in (v[0], v[1] and "tagged " + v[1]) if x), miss=n, ports=found[:12], more=len(found) > 12))
    nodes[spare]["maybe"] = maybe


def mark_gateway(nodes, links, ip, mac, reach=12):
    """
    Riunisce in un solo dispositivo "Gateway" le interfacce del gateway: il suo MAC e quelli vicini (12 prima e 12 dopo),
    ognuno con il cavo verso la porta dove lo si vede. Un secondo apparato gemello diventa "Gateway in stand-by".
    Restituisce lo switch a cui e' collegato, None se non si trova.
    """
    main = next((n for n in nodes.values() if mac and mac in n["macs"]), None)
    if not main:
        return None
    main["gateway"] = True
    gid = main["id"]
    boxes = {i for i, n in nodes.items() if n["snmp"] and n["type"] == "switch"}
    if gid in boxes:                                  # il gateway e' uno switch letto via SNMP: resta com'e'
        return gid
    num = lambda m: int(m.replace(":", ""), 16)
    first = lambda i: nodes[i]["macs"][0]
    close = lambda m, k: m[:8] == k[:8] and abs(num(m) - num(k)) <= reach
    lan = tuple(x.rsplit(".", 1)[0] + "." for x in [ip] + main["ips"])
    sure = {x for l in links if not l["approx"] for x in (l["a"], l["b"])}
    # un apparato con un proprio IP nella rete del gateway e' un altro apparato, magari comprato insieme
    free = {i for i, n in nodes.items() if i != gid and not n["snmp"] and n["type"] == "host" and i in sure and
            n["macs"] and not any(x.startswith(lan) and x not in [ip] + main["ips"] for x in n["ips"])}
    mine = {i for i in free if any(close(m, mac) for m in nodes[i]["macs"])}
    maker = vendor(mac)
    same = {i for i in free - mine if maker and not maker.startswith("MAC privato") and vendor(first(i)) == maker}
    # Due firewall in coppia (HA) mostrano su una porta il MAC virtuale e quello fisico: sembra uno switch non gestito, ma se
    # li' c'e' solo roba dello stesso produttore, senza un IP proprio in queste reti, e' sempre il gateway
    body, other = set(), {}
    for h in [i for i, n in nodes.items() if n["type"] == "hub"]:
        near = {x for l in links if h in (l["a"], l["b"]) for x in (l["a"], l["b"])} - {h} - boxes
        if near & (mine | {gid}) and near <= mine | same | {gid}:
            body |= near & same
        elif near & (mine | {gid}) and len(near - mine - {gid}) == 1 and near <= mine | free | {gid}:
            other[h] = next(iter(near - mine - {gid}))
    # l'elenco dei produttori puo' non conoscere il prefisso: MAC vicini fra loro, ognuno da solo con un MAC del gateway
    # su porte diverse, sono comunque le interfacce fisiche del gateway
    body |= {i for h, i in other.items() if any(j != i and close(first(i), first(j)) for j in other.values())}
    oui = {first(i)[:8] for i in body if not int(first(i)[:2], 16) & 2}
    same |= {i for i in free - mine if first(i)[:8] in oui}
    # le due unita' sono gemelle: l'altra ha MAC vicini fra loro, tanti quanti quelli del gateway (o i suoi fisici, se si vedono)
    counts, twins, left = {len(mine) + 1, len(body)}, [], sorted(same - body, key=lambda i: num(first(i)))
    while left:
        g = [i for i in left if close(first(i), first(left[0]))]
        left = [i for i in left if i not in g]
        if len(g) > 1 and len(g) in counts:
            twins.append(g)
    order = sorted(mine, key=lambda i: num(first(i))) + sorted(body, key=lambda i: num(first(i)))
    main.update(type="router", name="Gateway", ip=ip, macs=main["macs"] + [m for i in order for m in nodes[i]["macs"]],
                ips=list(dict.fromkeys([ip] + main["ips"] + [x for i in order for x in nodes[i]["ips"]])))
    join_ports(nodes, links, gid, mine | body)
    # ... e porta le stesse VLAN. Se i gruppi possibili sono piu' d'uno non si tira a indovinare
    vl = port_vlans(nodes, links, gid)
    twins = [g for g in twins if set().union(*(port_vlans(nodes, links, i) for i in g)) <= vl]
    if len(twins) == 1:
        g = twins[0]
        nodes[g[0]].update(type="router", name="Gateway in stand-by", gateway=True, standby=True,
                           macs=[m for i in g for m in nodes[i]["macs"]], ips=[x for i in g for x in nodes[i]["ips"]])
        join_ports(nodes, links, g[0], set(g[1:]))
        quiet_ports(nodes, links, gid, g[0])
    adj = collections.defaultdict(list)
    for l in links:
        adj[l["a"]].append(l["b"])
        adj[l["b"]].append(l["a"])
    q = [gid]
    for x in q:
        if x in boxes:
            return x
        q += [y for y in adj[x] if y not in q]
    return None


# ============================================================ switch senza SNMP: ricerca dell'IP probabile

_vendors = {}


def vendor(mac):
    """Produttore ricavato dalle prime sei cifre del MAC (elenco pubblico IEEE)."""
    if not mac:
        return ""
    if not _vendors:
        _vendors["-"] = ""
        if len(OUI) > 100:
            for line in zlib.decompress(base64.b85decode(OUI)).decode().split("\n"):
                name, codes = line.split("\t")
                name = {"Routerboard.com": "MikroTik (Routerboard)"}.get(name, name)
                for k in range(0, len(codes), 6):
                    _vendors[codes[k:k + 6]] = name
    if int(mac[:2], 16) & 2 and mac[:8].replace(":", "") not in _vendors:
        return "MAC privato o virtuale"
    return _vendors.get(mac[:8].replace(":", ""), "")


# chi produce quasi solo apparati di rete, chi produce anche altro, chi produce macchine virtuali
NETGEAR = re.compile(r"aruba|cisco(?!-linksys)|mikrotik|h3c|extreme net|allied tele|juniper|brocade|foundry|enterasys|"
                     r"edge-?core|accton|moxa|hirschmann|westermo|ruijie|arista|netgear|zyxel|d-link|3com|procurve|"
                     r"planet$|lancom|nortel|alcatel-lucent ent|digital data comm|trendnet|avaya|force10|^fs com|smc networks|"
                     r"levelone|alaxala|raisecom|^black box|microsens|repotec|centec|^belden|harting", re.I)
MAYBE = re.compile(r"hewlett|hpn supply|^dell|tp-link|ubiquiti|huawei$|linksys|tenda|edimax|engenius|grandstream|"
                   r"cambium|ruckus|teltonika|siemens|phoenix contact|fortinet|sophos|"
                   r"cudy|mercusys|draytek|luxul|snapav|^zte$|alcatel-lucent", re.I)
VIRTUAL = re.compile(r"vmware|xensource|proxmox|parallels|nutanix|pcs systemtechnik", re.I)
IS_SWITCH = re.compile(r"\bswitch(es)?\b|procurve|officeconnect|jetstream|easy smart|smart managed|web smart|prosafe|"
                       r"catalyst|edgeswitch|\bswos\b|arubaos-s|web management.{0,20}(gs|ds|tl)-?\d{3}|comware|"
                       r"\b(gs|ds|dgs|des|tl-s[gfl]|sg|sge|srw|crs|css)-?\d{3,4}", re.I)
IS_ROUTER = re.compile(r"routeros|webfig|mikrotik", re.I)
NOT_SWITCH = re.compile(r"printer|laserjet|officejet|kyocera|ricoh|brother|lexmark|epson|xerox|camera|webcam|\bnvr\b|\bdvr\b|"
                        r"hikvision|dahua|yealink|snom|ip ?phone|telefono|idrac|\bilo\b|integrated lights|synology|"
                        r"qnap|\bnas\b|esxi|vmware|proxmox|access ?point|instant ?on ap|\bunifi ap|\bpbx\b|3cx", re.I)


def open_port(ip, port, timeout=1.2):
    try:
        with socket.create_connection((ip, port), timeout):
            return True
    except OSError:
        return False


def web_page(ip, tls):
    """Titolo e testo della pagina iniziale. Nessun tentativo di accesso: si legge solo cio' che e' pubblico."""
    path, port = "/", 443 if tls else 80
    for _ in range(3):
        try:
            if tls:
                ctx = ssl.create_default_context()
                ctx.check_hostname, ctx.verify_mode = False, ssl.CERT_NONE       # certificati interni quasi mai validi
                try:
                    ctx.set_ciphers("DEFAULT:@SECLEVEL=0")                       # apparati datati
                    ctx.minimum_version = ssl.TLSVersion.TLSv1
                except (ssl.SSLError, ValueError):
                    pass
                c = http.client.HTTPSConnection(ip, port, timeout=3, context=ctx)
            else:
                c = http.client.HTTPConnection(ip, port, timeout=3)
            clock = None
            try:
                c.connect()
                sk = c.sock

                def stop():
                    try:
                        sk.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
                clock = threading.Timer(8, stop)      # tempo totale: chi risponde a goccia a goccia non blocca nulla
                clock.daemon = True
                clock.start()
                c.request("GET", path, headers={"User-Agent": "MappaLAN", "Accept": "text/html"})
                x = c.getresponse()
                to, server = x.getheader("Location", ""), x.getheader("Server", "") + " " + x.getheader("WWW-Authenticate", "")
                body = x.read(40000).decode("utf-8", "replace")
            finally:
                if clock:
                    clock.cancel()
                c.close()
        except (OSError, http.client.HTTPException, ValueError):
            return None
        if not to:
            m = re.search(r"http-equiv=.?refresh[^>]{0,200}url=['\"]?([^'\" >]+)", body, re.I)
            to = m.group(1) if m and len(body) < 3000 else ""
        if to:
            u = urlparse(to)
            if u.hostname and u.hostname != ip:                                  # mai verso altri indirizzi
                break
            new = u.scheme == "https" or tls and u.scheme != "http", "/" + (u.path or "/").lstrip("/")
            if new != (tls, path):
                tls, path = new
                port = u.port or (443 if tls else 80)
                continue
        break
    t = re.search(r"<title[^<>]{0,200}>([^<]{0,400})", body, re.I)
    title = re.sub(r"\s+", " ", t.group(1)).strip()[:80] if t else ""
    plain = re.sub(r"<(script|style)\b.*?(?:</\1>|\Z)|<[^<>]+>", " ", body, flags=re.I | re.S)
    return dict(title=text(title.encode()), text=(title + " " + server + " " + plain)[:6000])


def ssh_banner(ip):
    try:
        with socket.create_connection((ip, 22), 1.5) as s:
            s.settimeout(1.5)
            return text(s.recv(200)).split("\n")[0][:80] or "SSH"
    except OSError:
        return ""


def inspect_host(ip, snmp_port=161):
    """Impronta di un dispositivo: porte aperte, pagina iniziale, SNMPv3."""
    out = dict(web=None, ssh=ssh_banner(ip), telnet=open_port(ip, 23),
               desktop=open_port(ip, 445) or open_port(ip, 3389), printer=open_port(ip, 9100),
               camera=open_port(ip, 554), v3=snmp_v3_active(ip, snmp_port))
    for tls in (False, True):
        if not out["web"] or not out["web"]["title"]:
            out["web"] = web_page(ip, tls) or out["web"]
    return out


def makes_switches(n, known_oui):
    """Vero se il MAC e' di chi produce switch, o ha il prefisso di uno switch gia' riconosciuto. Chi risponde a SNMP
    come switch lo e' di sicuro."""
    if n["type"] == "switch":
        return True
    mac = n["macs"][0] if n["macs"] else ""
    v = vendor(mac)
    if not v or VIRTUAL.search(v) or v.startswith("MAC privato"):
        return False
    return bool(NETGEAR.search(v) or MAYBE.search(v) or mac[:8] in known_oui)


def judge(n, x, nets, known_oui):
    """Punteggio e motivi: quanto e' credibile che il dispositivo n sia uno switch con SNMP spento."""
    score, why, mac = 0, [], n["macs"][0] if n["macs"] else ""

    def add(p, t):
        nonlocal score
        score += p
        if p > 0:
            why.append(t)
    v = vendor(mac)
    if VIRTUAL.search(v) or v.startswith("MAC privato"):
        add(-40, "")
    elif NETGEAR.search(v):
        add(25, "produttore di apparati di rete: " + v)
    elif MAYBE.search(v):
        add(12, "produttore che fa anche switch: " + v)
    elif v:
        add(-20, "")
    if mac[:8] in known_oui:
        add(12, "stesso prefisso MAC di uno switch già riconosciuto")
    if n["type"] == "switch":
        add(45, "risponde a SNMP come switch, ma non è tra quelli selezionati")
    elif n["type"] in ("phone", "printer"):
        add(-70, "")
    elif n["type"] == "ap":
        add(-35, "")
    if re.search(r"(^|[^a-z])(sw|switch)([^a-z]|$)", n["name"], re.I):
        add(20, "il nome fa pensare a uno switch: " + n["name"])
    elif re.search(r"(^|[^a-z])(esxi?|vcenter|idrac|ilo|srv|server|nas)(\d|[^a-z]|$)", n["name"], re.I):
        add(-60, "")
    net = n["ip"].rsplit(".", 1)[0] if n["ip"] else ""
    if net in nets:
        sw, others = nets[net]
        add(22 if others <= 3 * sw + 5 else 5, "indirizzo nella rete degli altri switch")
    if x:
        w = x["web"]
        page = " ".join([w["title"], w["text"]] if w else []) + " " + x["ssh"] + " " + n["descr"]
        seen = "“%s”" % w["title"] if w and w["title"] else "testo della pagina o del servizio"
        if NOT_SWITCH.search((w["title"] if w else "") + " " + x["ssh"] + " " + n["descr"]):
            add(-60, "")
        elif IS_SWITCH.search(page):
            add(45, "la pagina web o il servizio parla di uno switch: " + seen)
        elif IS_ROUTER.search(page):
            add(20, "è un MikroTik, che può fare da switch: " + seen)
        elif w:
            add(5, "ha una pagina web" + (": " + seen if w["title"] else ""))
        if x["telnet"]:
            add(10, "telnet attivo")
        if x["ssh"] and not re.search(r"windows|ubuntu|debian|raspbian", x["ssh"], re.I):
            add(6, "SSH attivo")
        if x["v3"]:
            add(20, "risponde a SNMPv3 ma non a v1/v2c")
        if x["desktop"]:
            add(-60, "")
        if x["printer"] or x["camera"]:
            add(-60, "")
    return score, why


def find_hidden(nodes, links, inspect, each):
    """Per ogni "switch non gestito" cerca fra i dispositivi alle sue spalle quello che puo' essere lo switch stesso."""
    kids = collections.defaultdict(set)
    for l in links:
        for h, o in ((l["a"], l["b"]), (l["b"], l["a"])):
            if nodes[h]["type"] == "hub" and not nodes[o]["snmp"]:
                kids[h].add(o)
    sws = [n for n in nodes.values() if n["type"] == "switch" and n["snmp"]]
    nets = {}
    for net in {n["ip"].rsplit(".", 1)[0] for n in sws}:
        here = [n for n in nodes.values() if n["ip"] and n["ip"].rsplit(".", 1)[0] == net]
        k = sum(n["type"] == "switch" for n in here)
        nets[net] = (k, len(here) - k)
    known = {m[:8] for n in sws for m in n["macs"] if not int(m[:2], 16) & 2}
    small = {net for net, (k, o) in nets.items() if o <= 3 * k + 5}
    todo = {i for v in kids.values() for i in v}
    todo |= {n["id"] for n in nodes.values() if not n["snmp"] and n["type"] != "hub" and n["ip"] and
             (n["ip"].rsplit(".", 1)[0] in small or n["type"] == "switch")}
    # l'indirizzo si propone solo se il MAC e' di un produttore di switch: mai un server VMware, un PC o un NAS
    todo = [i for i in todo if not nodes[i].get("me") and makes_switches(nodes[i], known)]
    # prima i piu' promettenti: la verifica diretta si ferma a 300 dispositivi
    todo.sort(key=lambda i: (-judge(nodes[i], None, nets, known)[0], i))
    ask = [i for i in todo if nodes[i]["ip"] and nodes[i]["type"] not in ("phone", "printer")][:300]
    seen = dict(zip(ask, each(lambda i: inspect(nodes[i]["ip"]), ask))) if inspect else {}
    result = {}
    for i in todo:
        n = nodes[i]
        score, why = judge(n, seen.get(i), nets, known)
        if score < 25:
            continue
        w = (seen.get(i) or {}).get("web")
        result[i] = dict(id=i, ip=n["ip"], mac=n["macs"][0] if n["macs"] else "", vendor=vendor(n["macs"][0]) if n["macs"] else "",
                         title=w["title"] if w else "", score=score, why=why,
                         level="molto probabile" if score >= 65 else "probabile" if score >= 42 else "possibile")
        if score >= 42:
            n["guess"] = [result[i]]
    for h, v in kids.items():
        nodes[h]["guess"] = sorted((result[i] for i in v if i in result), key=lambda g: -g["score"])[:4]
        virt = sum(bool(VIRTUAL.search(vendor(nodes[i]["macs"][0]))) for i in v if nodes[i]["macs"])
        if virt >= 2 and virt >= 0.5 * len(v):
            nodes[h]["hint"] = "%d dispositivi su %d sono macchine virtuali: può essere un server di virtualizzazione." % (virt, len(v))


def bundled(lag, stp):
    """Porte dentro un'aggregazione che ha un proprio stato Spanning Tree: conta solo quello. Alcuni switch (HP 1920)
    danno le singole porte per bloccate, con se stesse come altro capo, anche quando l'aggregazione e' attiva."""
    return [i for i, g in lag.items() if g and g != i and i in stp and g in stp]


def stp_pairs(node):
    return [(p["bp"], p["sp"]) for p in node["ports"] if p.get("sp") and p.get("bp")]


def stp_port(node, num):
    """La porta che lo switch chiama num in Spanning Tree; None se non si puo' dire."""
    hit = next((p["i"] for p in node["ports"] if p.get("sp") == num), None)
    if hit is None and not any(a != b for a, b in stp_pairs(node)):
        hit = next((p["i"] for p in node["ports"] if p.get("bp") == num and not p.get("sp")), None)
    return hit


def beyond(nodes, links, o, port, node):
    """Uno switch con Spanning Tree spento lascia passare i messaggi degli altri: sembra di avere davanti quello dopo.
    Se la porta indicata ha gia' un cavo verso un altro switch, davanti c'e' quest'ultimo."""
    lag = next((p.get("lag") for p in o["ports"] if p["i"] == port), None)
    for l in links:
        for a, p, b in ((l["a"], l["ap"], l["b"]), (l["b"], l["bp"], l["a"])):
            if a == o["id"] and p is not None and p in (port, lag) and not l["approx"] and b != node["id"]:
                n = nodes.get(b)
                if n and (n["type"] == "hub" or n["type"] == "switch" and not any(
                        q.get("stp") in (2, 6) and q["oper"] == 1 for q in n["ports"])):
                    return b
    return None


def set_peers(nodes, node, desig, links=()):
    """Annota sulle porte bloccate lo switch che sta dall'altra parte. Restituisce True se qualcosa cambia."""
    changed = False
    for p in node["ports"]:
        peer, e = None, desig.get(p["i"])
        if e:
            o = next((n for n in nodes.values() if e[0] in n["macs"]), None)
            port = stp_port(o, e[1]) if o else None
            if o is node and echo_port(e, node["macs"], p.get("bp"), stp_pairs(node)):
                port = p["i"]
            peer = dict(mac=e[0], id=o["id"] if o else None, port=port, bp=e[1], vendor=vendor(e[0]))
            y = beyond(nodes, links, o, port, node) if o and o is not node and port is not None else None
            if y:
                peer.update(id=y, port=None, through=o["id"])
        if p.get("peer") != peer:
            p["peer"], changed = peer, True
    return changed


def pick_root(nodes, links):
    """Il centro dell'albero degli switch: la mappa risulta piu' equilibrata."""
    adj = collections.defaultdict(set)
    stop = {(i, q) for i, n in nodes.items() for p in n["ports"] if p.get("stp") in (2, 6) and p["oper"] == 1
            for q in (p["i"], p.get("lag"))}
    for l in links:
        if (l["a"], l["ap"]) in stop or (l["b"], l["bp"]) in stop:
            continue                                  # cavo di riserva: non conta come percorso
        if l.get("second") or l.get("gw"):
            continue
        adj[l["a"]].add(l["b"])
        adj[l["b"]].add(l["a"])
    cand = [i for i, n in nodes.items() if n["type"] == "switch" and n["snmp"]]
    best = None
    for c in cand:
        dist, q = {c: 0}, [c]
        for x in q:
            for y in adj[x]:
                if y not in dist:
                    dist[y] = dist[x] + 1
                    q.append(y)
        d = [dist[o] for o in cand if o in dist]
        key = (-len(d), max(d), sum(d), -len(adj[c]), c)
        if best is None or key < best:
            best = key
    return best[-1] if best else None


# ============================================================ applicazione

DEFAULTS = dict(ranges="", communities="public", version="2c", interval=30, rescan=0, identify=True, selected=[],
                smtp=dict(on=False, host="", port=587, tls="starttls", user="", sender="", to=""))


def data_path():
    base = os.path.dirname(os.path.abspath(sys.executable if getattr(sys, "frozen", False) else __file__))
    return os.path.join(base, "mappalan_dati.json")


def parse_ranges(s):
    """Accetta CIDR, intervalli 192.168.1.10-50 e IP singoli, separati da virgole o spazi."""
    out = {}
    for part in re.split(r"[\s,;]+", re.sub(r"\s*-\s*", "-", s.strip())):
        if not part:
            continue
        try:
            if "-" in part:
                a, b = part.split("-", 1)
                if "." not in b:
                    b = a.rsplit(".", 1)[0] + "." + b
                lo, hi = int(ipaddress.IPv4Address(a)), int(ipaddress.IPv4Address(b))
                if hi < lo:
                    raise ValueError
                size, gen = hi - lo + 1, (str(ipaddress.IPv4Address(x)) for x in range(lo, hi + 1))
            else:
                net = ipaddress.IPv4Network(part, strict=False)
                size, gen = net.num_addresses, (str(x) for x in net.hosts())
        except ValueError:
            raise ValueError("Intervallo non valido: " + part)
        if size + len(out) > MAX_ADDR + 2:
            raise ValueError("Troppi indirizzi: il massimo per scansione è %d." % MAX_ADDR)
        out.update(dict.fromkeys(gen))
    return list(out)


class Cancelled(Exception):
    pass


def revive(d):
    """Ricostruisce una lettura SNMP salvata in JSON (dove le chiavi numeriche diventano testo)."""
    d = json.loads(json.dumps(dict(d, logical=d.get("logical", {})), default=lambda v: v.decode("latin-1") if isinstance(v, bytes) else str(v)))
    for k in ("ifs", "pvid", "lag", "logical", "stp", "stp_vlans", "bports", "desig", "stpid", "tag", "untag", "vnames"):
        d[k] = {int(i): v for i, v in d.get(k, {}).items()}
    d["fdb"] = {m: tuple(v) for m, v in d["fdb"].items()}
    d["oid"] = tuple(d["oid"]) if isinstance(d["oid"], list) else ()
    return d


class App:
    confirm_wait = 20                                 # secondi prima della seconda lettura

    def __init__(self, path, snmp_port=161, ask=False):
        """Con ask non si apre (e non si interroga) nulla finche' l'utente non ha scelto il cliente."""
        self.base, self.snmp_port = path, snmp_port
        self.path, self.client, self.opened = None if ask else path, "", not ask
        self.lock = threading.RLock()
        self.pool = ThreadPoolExecutor(64)
        self.smtp_password = os.environ.get("MAPPALAN_SMTP_PASSWORD", "")
        self.wake = threading.Event()
        self.rev = int(time.time() * 1000)
        self.reset()
        self.load()

    def reset(self):
        self.settings = json.loads(json.dumps(DEFAULTS))
        self.nodes, self.links, self.custom, self.offsets = {}, [], {}, {}
        self.anchor = {}                             # dove stanno gli switch sistemati a mano (lo scrive la pagina)
        self.events = collections.deque(maxlen=500)
        self.portlog = collections.deque(maxlen=300)  # cambi di stato delle porte degli switch
        self.redo = False
        self.root_choice, self.last_scan, self.vers, self.bulk, self.cache = None, None, {}, {}, {}
        self.found, self.found_at, self.seen = [], None, {}      # apparati SNMP trovati; {id: [prima, ultima volta]}
        self.epoch = getattr(self, "epoch", 0) + 1       # invalida il lavoro in corso su dati precedenti
        self.clear_live()
        self.scan = dict(running=False, msg="", pct=0, error="")
        self.cancel = False

    def clear_live(self):
        self.status, self.fails, self.traffic, self.counters = {}, {}, {}, {}
        self.history = {}
        self.echo = {}                                # porte bloccate che indicano se stesse: (prima volta, letture)
        self.nostp = set()                            # switch che non pubblicano Spanning Tree
        self.read_at, self.was = {}, {}               # ultima lettura delle porte; {(switch, porta): chi c'era}

    @property
    def net(self):
        return RealNet("2c", self.snmp_port, self.vers, self.bulk, self._prefer())

    # --- clienti: ognuno ha il suo file, cosi' indirizzi, community e mappe non si mescolano mai
    def clients(self):
        out = []
        folder = os.path.join(os.path.dirname(self.base), "clienti")
        files = [self.base] + sorted(os.path.join(folder, f) for f in (os.listdir(folder) if os.path.isdir(folder) else [])
                                     if f.endswith(".json"))
        for p in files:
            try:
                with open(p, encoding="utf-8") as f:
                    m = re.match(r'\{"client": ("(?:[^"\\]|\\.)*"), "last_scan": ([\d.]+|null)', f.read(2000))
                name, last = (json.loads(m.group(1)), json.loads(m.group(2))) if m else ("", os.path.getmtime(p))
            except (OSError, ValueError):
                continue
            out.append(dict(id=os.path.basename(p) if p != self.base else "precedente", path=p, last=last,
                            name=name or "Mappa precedente", open=p == self.path))
        return sorted(out, key=lambda c: -(c["last"] or 0))

    def _client(self, i):
        c = next((c for c in self.clients() if c["id"] == i), None)
        if not c:
            raise ValueError("Cliente non trovato.")
        return c

    def _free_name(self, name, but=None):
        name = " ".join(str(name or "").split())[:80]
        if not name:
            raise ValueError("Scrivi il nome del cliente.")
        if any(c["name"].lower() == name.lower() and c["id"] != but for c in self.clients()):
            raise ValueError("Esiste già un cliente con questo nome.")
        return name

    def switch(self, path, name, opened=True):
        """Chiude l'archivio aperto e ne apre un altro. path None: non si salva nulla su disco."""
        with self.lock:
            self.save()
            self.cancel = True
            self.path, self.client, self.opened = path, name, opened
            self.smtp_password = os.environ.get("MAPPALAN_SMTP_PASSWORD", "")
            self.reset()
            self.load()
            self.bump()
        self.save()
        self.wake.set()

    def client_command(self, name, d):
        if name == "clients":
            return dict(list=[{k: v for k, v in c.items() if k != "path"} for c in self.clients()])
        if name == "open":
            c = self._client(d.get("client"))
            if not c["open"]:
                self.switch(c["path"], c["name"])
        elif name == "new":
            if d.get("temp"):
                return self.switch(None, "Senza salvare")
            title = self._free_name(d.get("name"))
            folder = os.path.join(os.path.dirname(self.base), "clienti")
            os.makedirs(folder, mode=0o700, exist_ok=True)
            self.switch(os.path.join(folder, uuid.uuid4().hex[:12] + ".json"), title)
        elif name == "rename":
            c = self._client(d.get("client"))
            title = self._free_name(d.get("name"), c["id"])
            with self.lock:
                if c["open"]:
                    self.client = title
                    self.bump()
                    self.save()
                else:
                    with open(c["path"], encoding="utf-8") as f:
                        data = json.load(f)
                    self._write(c["path"], dict(dict(client=title, last_scan=data.get("last_scan")), **dict(data, client=title)))
        elif name == "forget":
            c = self._client(d.get("client"))
            if c["open"]:
                self.switch(None, "", False)
            for p in (c["path"], c["path"] + ".tmp"):
                if os.path.exists(p):
                    os.remove(p)

    @staticmethod
    def _write(path, d):
        tmp = path + ".tmp"
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
            json.dump(d, f, ensure_ascii=False, default=str)
        os.replace(tmp, path)

    # --- salvataggio
    def load(self):
        try:
            if not self.path:
                raise FileNotFoundError
            with open(self.path, encoding="utf-8") as f:
                d = json.load(f)
        except FileNotFoundError:
            d = {}
        except (OSError, ValueError) as e:
            bak = self.path + ".danneggiato"
            print("Archivio illeggibile (%s): lo conservo in %s" % (e, bak))
            try:
                os.replace(self.path, bak)
            except OSError:
                pass
            d = {}
        for k in ("nodes", "links", "custom", "offsets", "anchor", "last_scan", "root_choice", "cache", "found", "found_at", "seen"):
            if k in d:
                setattr(self, k, scrub(d[k]))
        self.events.extend(e for e in d.get("events", []) if "\ufffd" not in e["msg"])
        self.portlog.extend(scrub(d.get("portlog", [])))
        self.vers = {n["ip"]: n["ver"] for n in list(self.nodes.values()) + self.found if n.get("ver") is not None}
        self.redo = bool(self.nodes) and d.get("format") != MAP_FORMAT
        if self.redo:
            self.cache = {}
        if not self.seen:
            self.seen = {i: [n.get("first", 0), n.get("last", 0)] for i, n in self.nodes.items() if n["type"] != "hub"}
        for k, v in d.get("settings", {}).items():
            if isinstance(v, dict):
                self.settings[k].update(v)
            else:
                self.settings[k] = v
        if not self.settings["ranges"]:
            ip = RealNet().local_ip()
            if not ip.startswith("127."):
                self.settings["ranges"] = str(ipaddress.ip_network(ip + "/24", strict=False))

    def save(self):
        with self.lock:
            if not self.path:
                return
            d = dict(client=self.client, last_scan=self.last_scan)       # per primi: l'elenco clienti legge solo questi
            d.update((k, getattr(self, k)) for k in ("nodes", "links", "custom", "offsets", "anchor", "last_scan",
                                               "root_choice", "settings", "cache", "found", "found_at", "seen"))
            d["events"], d["portlog"] = list(self.events), list(self.portlog)
            d["format"] = 0 if self.redo else MAP_FORMAT
            try:
                self._write(self.path, d)
            except OSError as e:
                print("Impossibile salvare i dati:", e)

    def bump(self):
        self.rev += 1

    def title(self, i):
        n = self.nodes.get(i, {})
        return self.custom.get(i, {}).get("label") or n.get("name") or n.get("ip") or i

    def event(self, kind, msg, node=None):
        with self.lock:
            self.events.append(dict(t=time.time(), kind=kind, msg=msg, node=node))

    def attached(self, i, p):
        """Chi risulta collegato a una porta secondo la mappa."""
        out = [self.title(o) for l in self.links for x, q, o in ((l["a"], l["ap"], l["b"]), (l["b"], l["bp"], l["a"]))
               if x == i and q is not None and q in (p["i"], p.get("lag")) and not l["approx"] and not l.get("guess") and o in self.nodes]
        return ", ".join(out[:2]) + (" e altri %d" % (len(out) - 2) if len(out) > 2 else "")

    def port_change(self, kind, i, p, now):
        """kind: up, down, block, free. late: il cambio e' avvenuto mentre nessuno guardava, l'ora e' quella della scoperta."""
        last = self.read_at.get(i)
        self.portlog.append(dict(t=now, kind=kind, node=i, sw=self.title(i), port=p["name"], alias=p.get("alias") or "",
                                 dev=self.was.pop((i, p["i"]), None) or self.attached(i, p),
                                 late=last is None or now - last > max(120, 3 * int(self.settings["interval"]))))

    def watched(self, i):
        w = self.custom.get(i, {}).get("watch")
        return w if w is not None else self.nodes[i]["type"] in ("switch", "router", "ap")

    # --- scansione
    def start_scan(self, kind="map"):
        """kind "discover": cerca gli apparati SNMP. kind "map": legge le tabelle degli switch scelti."""
        with self.lock:
            if self.scan["running"]:
                return
            self.cancel = False
            self.scan = dict(running=True, msg="Avvio", pct=0, error="")
            epoch = self.epoch
        threading.Thread(target=self._run, args=(epoch, self._discover if kind == "discover" else self._map), daemon=True).start()

    def _run(self, epoch, job):
        try:
            job(epoch)
            self.save()
            self.wake.set()
        except Cancelled:
            if epoch == self.epoch:
                self.scan = dict(running=False, msg="", pct=0, error="")
        except Exception as e:
            if epoch == self.epoch:
                self.scan = dict(running=False, msg="", pct=0,
                                 error=str(e) if isinstance(e, ValueError) else "Operazione interrotta: %r" % e)

    def _each(self, epoch, fn, items, label, lo, hi):
        items, out = list(items), []
        work = [self.pool.submit(fn, x) for x in items]
        for k, w in enumerate(work):
            while True:
                if self.cancel or epoch != self.epoch:        # i lavori gia' partiti finiscono per conto loro
                    for x in work:
                        x.cancel()
                    old, self.pool = self.pool, ThreadPoolExecutor(64)
                    old.shutdown(wait=False)
                    raise Cancelled
                if w.done() or wait([w], 0.3).done:
                    break
            out.append(w.result())
            self.scan.update(msg="%s (%d di %d)" % (label, k + 1, len(items)),
                             pct=lo + (hi - lo) * (k + 1) // len(items))
        return out

    def _comms(self):
        return [c.strip() for c in self.settings["communities"].split(",") if c.strip()] or ["public"]

    def _prefer(self):
        """{community: 0 v1, 1 v2c}. Le versioni sono nello stesso ordine delle community; una sola vale per tutte."""
        vv = [v.strip() for v in self.settings["version"].split(",")]
        return {c: 0 if (vv[k] if k < len(vv) else vv[0]) == "1" else 1 for k, c in enumerate(self._comms())}

    def _prober(self, net, alive):
        """Trova la community che funziona, partendo da quella gia' nota."""
        comms = self._comms()
        known = {f["ip"]: f.get("comm") for f in self.found}

        def probe(ip):
            first = known.get(ip)
            if hasattr(net, "find"):
                c = net.find(ip, ([first] if first in comms else []) + [c for c in comms if c != first], ip in alive or ip in known)
                return (ip, c) if c else None
            for c in ([first] if first in comms else []) + [c for c in comms if c != first]:
                if net.probe(ip, c, ip in alive or ip in known):
                    return ip, c
        return probe

    def _discover(self, epoch):
        """Fase 1: elenco degli apparati con SNMP funzionante, da cui l'utente sceglie gli switch."""
        net, ips = self.net, parse_ranges(self.settings["ranges"])
        if not ips:
            raise ValueError("Indica nelle impostazioni gli indirizzi da analizzare.")
        rt = self._each(epoch, net.ping, ips, "Ping", 0, 35)
        alive = {i for i, r in zip(ips, rt) if r is not None}
        hits = [x for x in self._each(epoch, self._prober(net, alive), ips, "Ricerca SNMP", 35, 80) if x]

        def card(x):
            try:
                return dict(brief(net, *x), comm=x[1], ver=self.vers.get(x[0]))
            except Exception as e:                          # un apparato anomalo non deve fermare la ricerca
                self.event("warn", "Lettura SNMP di %s non riuscita: %s" % (x[0], e))
        found = [f for f in self._each(epoch, card, hits, "Identificazione", 80, 100) if f]
        with self.lock:
            if epoch != self.epoch:
                return
            have = {f["ip"] for f in found}
            # gli switch gia' scelti che oggi tacciono restano in elenco, segnalati
            found += [dict(f, missing=True) for f in self.found
                      if f["ip"] in self.settings["selected"] and f["ip"] not in have]
            self.found = sorted(found, key=lambda f: ipaddress.ip_address(f["ip"]))
            self.found_at = time.time()
            self.scan = dict(running=False, msg="", pct=100, error="" if found else
                             "Nessun apparato risponde a SNMP. Controlla indirizzi, community e versione nelle impostazioni.")
            self.event("info", "Ricerca completata: %d switch e %d altri apparati con SNMP funzionante." % (
                sum(f["switch"] for f in found), sum(not f["switch"] for f in found)))
            self.bump()

    def select(self, ips):
        """Fase 2: l'utente ha scelto. Da qui in poi si interrogano solo questi apparati."""
        ok = {f["ip"] for f in self.found}
        chosen = [str(i) for i in ips if i in ok]
        if not chosen:
            raise ValueError("Seleziona almeno uno switch.")
        with self.lock:
            if self.scan["running"]:
                raise ValueError("Attendi la fine dell'operazione in corso.")
            self.settings["selected"] = chosen
            self.bump()
        self.save()
        self.start_scan("map")

    def _map(self, epoch):
        """Fase 3: tabella switch / MAC / porta degli switch scelti, e topologia ricavata solo da quella."""
        net, s = self.net, self.settings
        chosen = list(s["selected"])
        if not chosen:
            raise ValueError("Prima cerca gli switch e scegli quali usare.")
        ips = list(dict.fromkeys(chosen + parse_ranges(s["ranges"])))
        # il ping a tutta la rete fa passare traffico: cosi' le tabelle MAC degli switch sono aggiornate
        rt = self._each(epoch, net.ping, ips, "Aggiornamento tabelle MAC", 0, 30)
        alive = {i for i, r in zip(ips, rt) if r is not None}
        hits = [x for x in self._each(epoch, self._prober(net, alive), chosen, "Contatto gli switch", 30, 40) if x]

        def read(x):
            try:
                return collect(net, *x)
            except Exception as e:
                self.event("warn", "Lettura SNMP di %s non riuscita: %s" % (x[0], e))
        devs = [d for d in self._each(epoch, read, hits, "Lettura tabelle MAC", 40, 80) if d]
        with self.lock:
            if epoch != self.epoch:                         # nel frattempo e' stato aperto un altro cliente
                raise Cancelled
            devs = self._remember(devs, chosen)
        if not devs:
            raise ValueError("Nessuno degli switch scelti risponde a SNMP.")
        silent = [ip for ip in chosen if not any(ip in d["ips"] for d in devs)]
        empty = [d["name"] or d["ip"] for d in devs if d["switch"] and not d["fdb"]]
        arp = net.local_arp()                               # serve solo a dare un IP ai MAC, e a riconoscere il gateway
        gate = net.gateway()
        gmac = arp.get(gate)
        for d in devs:
            arp.update(d["arp"])
        me, mymac = net.local_ip(), net.local_mac()
        if mymac:
            arp.setdefault(me, mymac)
        others = {f["mac"]: f for f in self.found if f["switch"] and f["ip"] not in chosen and f["mac"]}
        others.update({arp[f["ip"]]: f for f in self.found if f["switch"] and f["ip"] not in chosen and f["ip"] in arp})
        macs = {m for d in devs for m in d["fdb"]}
        inside = set(ips)
        named = sorted(i for i, m in arp.items() if m in macs and i in inside)
        names = dict(zip(named, self._each(epoch, net.name, named, "Nomi", 80, 90)))
        doubts = []
        nodes, links = build_topology(copy.deepcopy(devs), arp, alive, names, me, mymac, others, doubts=doubts)
        if doubts:
            skip = self._confirm(epoch, net, doubts, dict(hits))
            nodes, links = build_topology(copy.deepcopy(devs), arp, alive, names, me, mymac, others, skip)

        top = mark_gateway(nodes, links, gate, gmac)

        def look(ip):
            try:
                return net.inspect(ip)
            except Exception:                               # una pagina anomala non deve fermare la scansione
                return None
        find_hidden(nodes, links, look if s["identify"] else None,
                    lambda f, xs: self._each(epoch, f, xs, "Ricerca switch nascosti", 90, 99))
        for n in nodes.values():
            if n["snmp"]:
                n["ver"] = self.vers.get(n["ip"])
        with self.lock:
            if epoch != self.epoch:
                return
            self.apply(nodes, links)
            if top and not self.last_scan and not self.root_choice:      # prima mappa: la radice e' lo switch del gateway
                self.root_choice = top
            self.last_scan = time.time()
            self.nostp = set()
            warn = []
            if silent:
                warn.append("non rispondono a SNMP: " + ", ".join(silent))
            if empty:
                warn.append("non forniscono la tabella MAC: " + ", ".join(empty))
            doubt = [n["name"] or n["ip"] for n in nodes.values() if n.get("doubt")]
            if doubt:
                warn.append("non compaiono nelle tabelle degli altri, posizione da verificare: " + ", ".join(doubt))
            self.scan = dict(running=False, msg="", pct=100, error="Mappa incompleta, alcuni switch " + "; ".join(warn) + "." if warn else "")
            if warn:
                self.event("warn", self.scan["error"])
            self.event("info", "Mappa aggiornata da %d switch: %d righe nella tabella MAC, %d dispositivi." % (
                sum(d["switch"] for d in devs), sum(len(d["fdb"]) for d in devs),
                sum(n["type"] != "hub" for n in nodes.values())))
            self.bump()

    def _confirm(self, epoch, net, doubts, comm):
        """Seconda lettura degli switch fra cui sembra esserci un apparato non gestito: restituisce i MAC smentiti."""
        wait = self.confirm_wait
        for k in range(wait):
            if self.cancel or epoch != self.epoch:
                raise Cancelled
            self.scan.update(msg="Verifico %d possibili switch non gestiti (%d s)" % (len(doubts), wait - k), pct=90)
            time.sleep(1)

        def again(ip):
            try:
                return ip, collect(net, ip, comm[ip])["fdb"] if ip in comm else None
            except Exception:
                return ip, None
        ips = sorted({ip for x in doubts for ip, _ in x["ends"]})
        new = dict(self._each(epoch, again, ips, "Verifica switch non gestiti", 90, 90))
        wrong = set()
        for x in doubts:
            (top, p), below = x["ends"][0], x["ends"][1:]
            for m in x["macs"]:
                a = (new.get(top) or {}).get(m)
                if not a or a[0] != p or not any((new.get(ip) or {}).get(m, (None,))[0] == q for ip, q in below):
                    wrong.add(m)                      # si e' spostato, o la conferma non c'e': nel dubbio non si disegna
        return wrong

    def mac_table(self):
        """La tabella da cui nasce la mappa: una riga per ogni MAC visto da ogni switch scelto."""
        with self.lock:
            owner = {m: n for n in self.nodes.values() for m in n["macs"]}
            sw = {ip: n for n in self.nodes.values() if n.get("snmp") for ip in n["ips"]}
            rows = []
            for ip in self.settings["selected"]:
                c = self.cache.get(ip)
                if not c:
                    continue
                d = c["dev"]
                ifs = {int(k): v for k, v in d["ifs"].items()}
                nm = lambda i: (ifs[i]["name"] or ifs[i]["descr"]) if i in ifs else "?"
                members = collections.defaultdict(list)
                for k, g in d["lag"].items():
                    members[g].append(nm(int(k)))
                node = sw.get(ip)
                title = self.title(node["id"]) if node else d["name"] or ip
                for m, (p, vlan) in d["fdb"].items():
                    o = owner.get(m)
                    port = nm(p) + (" (%s)" % ", ".join(members[p]) if members.get(p) else "")
                    rows.append(dict(sw=title, swip=ip, port=port, mac=m, vlan=vlan, ip=o["ip"] if o else "",
                                     name=self.title(o["id"]) if o and (o["name"] or self.custom.get(o["id"], {}).get("label")) else "",
                                     vendor=vendor(m), id=o["id"] if o else None, isw=bool(o and o["type"] == "switch"), t=c["t"]))
        key = lambda t: [int(x) if x.isdigit() else x.lower() for x in re.split(r"(\d+)", t)]
        rows.sort(key=lambda x: (x["sw"].lower(), x["swip"], [(isinstance(k, str), k) for k in key(x["port"])], x["mac"]))
        return rows

    def table_csv(self):
        f = io.StringIO()
        w = csv.writer(f, delimiter=";")
        w.writerow(["Switch", "IP switch", "Porta fisica", "MAC address", "VLAN", "IP", "Nome", "Produttore", "Letta il"])
        for x in self.mac_table():
            w.writerow(["'" + v if str(v)[:1] in ("=", "+", "-", "@") else v for v in (
                x["sw"], x["swip"], x["port"], x["mac"], "" if x["vlan"] is None else x["vlan"], x["ip"], x["name"],
                x["vendor"], time.strftime("%d/%m/%Y %H:%M", time.localtime(x["t"])))])
        return "\ufeff" + f.getvalue()

    def _remember(self, devs, ips):
        """Un pacchetto perso non deve far sparire uno switch: se manca qualcosa vale l'ultima lettura buona."""
        now, got = time.time(), {}
        for d in devs:
            c = self.cache.get(d["ip"])
            if d.get("short"):
                self.event("warn", "%s: %d porte lette solo in parte, sul frontale possono mancare. Aggiorna la mappa." % (
                    d["name"] or d["ip"], d["short"]))
                for i, f in d["ifs"].items():         # il tipo di una porta non cambia: vale quello gia' noto
                    f["type"] = f["type"] or (c["dev"]["ifs"].get(i) or {}).get("type", 0) if c else f["type"]
            if c and c["dev"]["fdb"] and not d["fdb"]:
                self.event("warn", "%s: tabella MAC non letta, uso quella del %s." % (
                    d["name"] or d["ip"], time.strftime("%d/%m %H:%M", time.localtime(c["t"]))))
                d = revive(c["dev"])
            else:
                self.cache[d["ip"]] = dict(t=now, dev=revive(d))
            got[d["ip"]] = d
        for ip, c in list(self.cache.items()):
            if now - c["t"] > 30 * 86400:
                del self.cache[ip]
            elif ip in ips and ip not in got and not any(ip in d["ips"] for d in devs):
                got[ip] = dict(revive(c["dev"]), old=True)
                self.event("warn", "%s (%s) non ha risposto a SNMP in questa scansione, uso i dati del %s." % (
                    c["dev"]["name"] or "Apparato", ip, time.strftime("%d/%m %H:%M", time.localtime(c["t"]))))
        return list(got.values())

    def support(self):
        """Dati per l'assistenza: nessuna community ne' impostazione email."""
        with self.lock:
            cache = {ip: dict(t=c["t"], dev={k: v for k, v in c["dev"].items() if k not in ("community", "hw")})
                     for ip, c in self.cache.items()}
            nodes = [{k: v for k, v in n.items() if k not in ("community", "ports", "hw")} for n in self.nodes.values()]
            return json.dumps(dict(versione=VERSION, sistema=platform.platform(), ranges=self.settings["ranges"],
                                   snmp=self.settings["version"], letture=cache, nodi=nodes, collegamenti=self.links,
                                   trovati=[{k: v for k, v in f.items() if k != "comm"} for f in self.found],
                                   scelti=self.settings["selected"],
                                   eventi=list(self.events)[-100:]), ensure_ascii=False, indent=1)

    def apply(self, nodes, links):
        """Sostituisce la mappa con quella appena calcolata. Restano nomi e note scritti a mano."""
        now, old, first = time.time(), self.nodes, not self.nodes or self.redo
        redo, self.redo = self.redo, False
        fresh = []
        for i, n in nodes.items():
            prev = old.get(i)
            if prev:
                n["name"] = n["name"] or prev["name"]
                n["answers"] = prev.get("answers", False)
            if n["type"] == "hub":
                n["first"] = n["last"] = now
                continue
            if i not in self.seen and not first:
                fresh.append(i)
            n["first"] = self.seen.setdefault(i, [now, now])[0]
            n["last"] = self.seen[i][1] = now
        self.seen = {i: v for i, v in self.seen.items() if now - v[1] < 90 * 86400}
        owner = {m: i for i, n in nodes.items() for m in n["macs"]}
        for i, n in old.items():                            # stesso apparato, ora riconosciuto meglio
            twin = next((owner[k] for k in [i] + n["macs"] if k in owner), None)
            if i not in nodes and twin and i in self.custom:
                self.custom.setdefault(twin, self.custom.pop(i))
        before = {} if redo else {i: self._place(i, self.links) for i in old if old[i]["type"] == "host"}
        for i, n in nodes.items():                          # le porte cambiate le segnala il monitoraggio, subito dopo
            prev = {} if redo else {p["i"]: p for p in old.get(i, {}).get("ports", [])}
            for p in n.get("ports", []):
                q = prev.get(p["i"])
                if q and q["name"] == p["name"] and (q["oper"] == 1) != (p["oper"] == 1):
                    self.was[i, p["i"]] = self.attached(i, q)
                    p["oper"] = q["oper"]
                    self.wake.set()
        self.nodes, self.links = nodes, links
        for i, p in before.items():
            q = self._place(i, links)
            if p and q and p != q and not p[0].startswith("hub:") and p[0] in nodes:
                self.event("move", "%s spostato da %s a %s" % (self.title(i), self._port(p, old), self._port(q, nodes)), i)
        for i in fresh:
            self.event("new", "Nuovo dispositivo: %s" % self.title(i), i)
        for m in (self.status, self.fails):
            for k in list(m):
                if k not in nodes:
                    del m[k]

    @staticmethod
    def _place(i, links):
        for l in links:
            for x, y, p in ((l["a"], l["b"], l["bp"]), (l["b"], l["a"], l["ap"])):
                if x == i and p is not None and not l["approx"] and not l.get("guess"):
                    return y, p
        return None

    def _port(self, p, nodes):
        n = nodes.get(p[0], {})
        name = next((x["name"] for x in n.get("ports", []) if x["i"] == p[1]), p[1])
        return "%s porta %s" % (self.title(p[0]), name)

    # --- monitoraggio
    def monitor(self):
        while True:
            self.wake.wait(max(5, int(self.settings["interval"])))
            self.wake.clear()
            try:
                self.poll()
                r = int(self.settings["rescan"])
                if r and self.settings["selected"] and self.last_scan and time.time() - self.last_scan > r * 60:
                    self.start_scan()
            except Exception as e:
                print("Errore di monitoraggio:", repr(e))

    def poll(self):
        with self.lock:
            net, epoch, began = self.net, self.epoch, time.time()
            todo = [(i, n["ip"], n.get("community")) for i, n in self.nodes.items() if n["ip"]]
        ok = list(self.pool.map(lambda x: self._check(net, x), todo))
        changes = []
        with self.lock:
            if epoch != self.epoch:
                return
            for (i, ip, _), rtt in zip(todo, ok):
                if i not in self.nodes:
                    continue
                old = self.status.get(i, {}).get("s")
                if rtt is not None:
                    self.fails[i] = 0
                    self.nodes[i]["answers"] = True
                    self.nodes[i]["last"] = time.time()
                    if old == "down":
                        changes.append((i, "up"))
                    self.status[i] = dict(s="up", rtt=rtt)
                else:
                    self.fails[i] = self.fails.get(i, 0) + 1
                    if not self.nodes[i].get("answers"):
                        self.status[i] = dict(s="mute", rtt=None)       # non ha mai risposto: forse un firewall
                    elif self.fails[i] >= 2 or old is None:
                        if old != "down":
                            changes.append((i, "down"))
                        self.status[i] = dict(s="down", rtt=None)
            lines = []
            for i, k in changes:
                msg = "%s %s" % (self.title(i), "non risponde" if k == "down" else "di nuovo raggiungibile")
                self.event(k, msg, i)
                if self.watched(i):
                    lines.append(msg + " (%s)" % self.nodes[i]["ip"])
            infra = [(i, n["ip"], n["community"]) for i, n in self.nodes.items()
                     if n.get("snmp") and n["type"] in ("switch", "router")
                     and self.status.get(i, {}).get("s") != "down"]
        list(self.pool.map(lambda x: self._counters(net, epoch, *x), infra))
        if lines and self.settings["smtp"]["on"]:
            threading.Thread(target=self._mail_quiet, args=(lines,), daemon=True).start()
        if changes or len(self.portlog) and self.portlog[-1]["t"] >= began:
            self.save()

    @staticmethod
    def _check(net, x):
        _, ip, comm = x
        r = net.ping(ip)
        if r is None and comm:
            t = time.monotonic()
            if net.get(ip, comm, SYS + (3, 0)) is not None:
                r = round((time.monotonic() - t) * 1000, 1)
        return r

    def _counters(self, net, epoch, i, ip, comm):
        def col(b):
            return {k[-1]: v for k, v in net.walk(ip, comm, b) if k and isinstance(v, int)}
        wide = True
        rx, tx = col(IFX + (6,)), col(IFX + (10,))
        if not rx:
            wide, rx, tx = False, col(IFT + (10,)), col(IFT + (16,))
        t = time.time()
        with self.lock:
            ports = self.nodes.get(i, {}).get("ports", [])
            # le tabelle Cisco per VLAN si rileggono solo con la scansione
            follow = i not in self.nostp and not any(p.get("stpv") for p in ports)
            mapped = any(p.get("bp") for p in ports)
        stp = col(STP) if follow else {}
        if follow and not stp:
            self.nostp.add(i)
        bmap = {v: k for k, v in col(BRIDGE + (1, 4, 1, 2)).items()} if stp and not mapped else {}
        desig = {}
        if any(v in (2, 6) for v in stp.values()):
            who, dport = (dict((k[-1], v) for k, v in net.walk(ip, comm, STP[:-1] + (c,)) if k) for c in (8, 9))
            desig = {k: bridge_peer(who.get(k), dport.get(k)) for k, v in stp.items() if v in (2, 6)}
        oper, err, disc = col(IFT + (8,)), col(IFT + (14,)), col(IFT + (13,))
        with self.lock:
            if epoch != self.epoch or i not in self.nodes:
                return
            if stp and not mapped:
                for p in self.nodes[i]["ports"]:
                    p["bp"] = bmap.get(p["i"], None if bmap else p["i"])
            mine = {p["i"]: p for p in self.nodes[i]["ports"]}
            for x in bundled({x: p.get("lag") for x, p in mine.items()},
                             {x for x, p in mine.items() if p.get("bp") in stp}):
                stp.pop(mine[x]["bp"], None)
                desig.pop(mine[x]["bp"], None)
                mine[x]["stp"] = None
            for k in stp:
                if stp[k] == 2 and echo_port(desig.get(k), self.nodes[i]["macs"], k, stp_pairs(self.nodes[i])):
                    first, times = self.echo.get((i, k), (t, 0))
                    self.echo[i, k] = first, times + 1
                    if t - first < 60 or times < 2:
                        stp[k] = 3
                else:
                    self.echo.pop((i, k), None)
            if stp and set_peers(self.nodes, self.nodes[i], {
                    p["i"]: desig[p["bp"]] for p in self.nodes[i]["ports"] if desig.get(p.get("bp"))}, self.links):
                self.bump()
            for p in self.nodes[i]["ports"]:
                x = p["i"]
                if x in oper:
                    if (p["oper"] == 1) != (oper[x] == 1) and p["type"] in (6, 117, 62, 69) and not p.get("logical"):
                        self.port_change("up" if oper[x] == 1 else "down", i, p, t)
                    if p["oper"] != oper[x] and p["type"] in (6, 117, 62, 69) and \
                            any((l["a"], l["ap"]) == (i, x) or (l["b"], l["bp"]) == (i, x) for l in self.links):
                        self.event("port", "%s porta %s: link %s" %
                                   (self.title(i), p["name"], "attivo" if oper[x] == 1 else "assente"), i)
                    p["oper"] = oper[x]
                new = stp.get(p.get("bp"))
                if new in (1, 2, 3, 4, 5, 6):
                    was, now = (v in (2, 6) and p["oper"] == 1 for v in (p.get("stp"), new))
                    if was != now and p["oper"] == 1 and p.get("stp"):
                        self.port_change("block" if now else "free", i, p, t)
                        self.event("port", "%s porta %s: %s" % (self.title(i), p["name"],
                                   "bloccata da Spanning Tree" if now else "sbloccata da Spanning Tree, ora attiva"), i)
                    p["stp"] = new
                if x not in rx or x not in tx:
                    continue
                key = "%s|%s" % (i, x)
                old = self.counters.get(key)
                self.counters[key] = (t, rx[x], tx[x])
                if old and t > old[0]:
                    dr, dt = rx[x] - old[1], tx[x] - old[2]
                    if not wide:
                        dr, dt = dr % 2**32, dt % 2**32
                    if dr < 0 or dt < 0:                      # contatori azzerati: apparato riavviato
                        continue
                    a, b = dr * 8 / (t - old[0]), dt * 8 / (t - old[0])
                    self.traffic[key] = [round(a), round(b), err.get(x, 0), disc.get(x, 0)]
                    self.history.setdefault(key, collections.deque(maxlen=240)).append([round(t), round(a), round(b)])
            if oper:
                self.read_at[i] = t

    # --- avvisi
    def send_mail(self, lines, subject="MappaLAN: cambiamento di stato"):
        c = self.settings["smtp"]
        m = EmailMessage()
        m["Subject"], m["From"], m["To"] = subject, c["sender"] or c["user"], c["to"]
        m.set_content(time.strftime("%d/%m/%Y %H:%M:%S") + "\n\n" + "\n".join("- " + x for x in lines) + "\n")
        ctx = ssl.create_default_context()
        cls = smtplib.SMTP_SSL if c["tls"] == "ssl" else smtplib.SMTP
        kw = dict(context=ctx) if c["tls"] == "ssl" else {}
        with cls(c["host"], int(c["port"]), timeout=15, **kw) as s:
            if c["tls"] == "starttls":
                s.starttls(context=ctx)
            if c["user"] and self.smtp_password:
                s.login(c["user"], self.smtp_password)
            s.send_message(m)

    def _mail_quiet(self, lines):
        try:
            self.send_mail(lines)
        except Exception as e:
            self.event("warn", "Email di avviso non inviata: %s" % e)

    # --- comandi dall'interfaccia
    def update_settings(self, d):
        new = json.loads(json.dumps(self.settings))
        for k in ("ranges", "communities", "version", "interval", "rescan"):
            if k in d:
                new[k] = d[k]
        if "identify" in d:
            new["identify"] = bool(d["identify"])
        for k, v in (d.get("smtp") or {}).items():
            if k in new["smtp"]:
                new["smtp"][k] = v
        parse_ranges(str(new["ranges"]))
        try:
            new["interval"] = min(3600, max(5, int(new["interval"])))
            new["rescan"] = min(10080, max(0, int(new["rescan"])))
            new["smtp"]["port"] = int(new["smtp"]["port"])
        except (TypeError, ValueError):
            raise ValueError("Intervalli e porta devono essere numeri.")
        new["version"], new["communities"] = str(new["version"]), str(new["communities"])
        vv, cc = [v.strip() for v in new["version"].split(",")], [c for c in new["communities"].split(",") if c.strip()]
        if any(v not in ("1", "2c") for v in vv) or len(vv) not in (1, len(cc)):
            raise ValueError("Versione SNMP non valida.")
        with self.lock:
            self.settings = new
            if d.get("smtp_password"):
                self.smtp_password = str(d["smtp_password"])
            self.bump()
        self.save()

    def in_ranges(self):
        """Indirizzi scelti nelle impostazioni (ricalcolati solo quando cambiano)."""
        key = self.settings["ranges"]
        if getattr(self, "_ranges", (None,))[0] != key:
            try:
                self._ranges = key, frozenset(parse_ranges(key))
            except ValueError:
                self._ranges = key, frozenset()
        return self._ranges[1]

    def state(self, rev):
        with self.lock:
            out = dict(client=self.client, cid=self.path or self.client, opened=self.opened, rev=self.rev, status=self.status, traffic=self.traffic, scan=self.scan,
                       events=list(self.events)[-200:], changes=list(self.portlog)[-200:], last=self.last_scan, found_at=self.found_at,
                       oper={i: {p["i"]: p["oper"] for p in n["ports"]} for i, n in self.nodes.items() if n["ports"]},
                       stp={i: {p["i"]: p["stp"] for p in n["ports"] if p.get("stp")}
                            for i, n in self.nodes.items() if any(p.get("stp") for p in n["ports"])})
            if rev != str(self.rev):
                inside = self.in_ranges()
                root = self.root_choice if self.root_choice in self.nodes else pick_root(self.nodes, self.links)
                out.update(links=self.links, offsets=self.offsets, anchor=self.anchor, settings=self.settings, root=root,
                           found=[{k: v for k, v in f.items() if k != "comm"} for f in self.found],
                           nodes=[dict({k: v for k, v in n.items() if k != "community"},
                                       **{"label": "", "note": "", **self.custom.get(i, {}), "watch": self.watched(i), "inside": any(ip in inside for ip in n["ips"]), "vendor": vendor(n["macs"][0] if n["macs"] else "")})
                                  for i, n in self.nodes.items()])
            return json.dumps(out, default=str)

    def export_csv(self):
        f = io.StringIO()
        w = csv.writer(f, delimiter=";")
        w.writerow(["Nome", "Tipo", "IP", "MAC", "Produttore", "Stato", "Collegato a", "Porta", "VLAN", "Posizione certa",
                    "Possibile switch senza SNMP", "Descrizione", "Luogo", "Note", "Prima rilevazione", "Ultima rilevazione"])

        def safe(v):                                   # evita che Excel interpreti i nomi come formule
            v = str(v if v is not None else "")
            return "'" + v if v[:1] in ("=", "+", "-", "@", "\t") else v
        kinds = dict(switch="Switch", router="Router", ap="Access point", phone="Telefono", printer="Stampante",
                     host="Host", hub="Switch non gestito")
        states = dict(up="Attivo", down="Non risponde", mute="Non risponde al ping")
        ts = lambda t: time.strftime("%d/%m/%Y %H:%M", time.localtime(t)) if t else ""
        with self.lock:
            for i, n in self.nodes.items():
                rows = []
                for l in self.links:
                    for x, y, p in ((l["a"], l["b"], l["bp"]), (l["b"], l["a"], l["ap"])):
                        if x == i and (n["type"] not in ("switch", "hub") or self.nodes.get(y, {}).get("type") in ("switch", "hub")):
                            pn = next((q["name"] for q in self.nodes.get(y, {}).get("ports", []) if q["i"] == p), "")
                            rows.append((self.title(y), pn, "no" if l["approx"] or l.get("guess") else "sì"))
                for to, port, sure in rows or [("", "", "")]:
                    w.writerow(map(safe, [self.title(i), kinds.get(n["type"], n["type"]), " ".join(n["ips"]),
                                          " ".join(n["macs"][:1]), vendor(n["macs"][0] if n["macs"] else ""), states.get(self.status.get(i, {}).get("s"), ""),
                                          to, port, n.get("vlan"), sure,
                                          ", ".join("%s (%s)" % (g["ip"] or g["mac"], g["level"]) for g in n.get("guess") or []),
                                          n["descr"].replace("\n", " "), n["location"],
                                          self.custom.get(i, {}).get("note", ""), ts(n.get("first")), ts(n.get("last"))]))
        return "\ufeff" + f.getvalue()

    def _peer_text(self, e):
        if not e:
            return ""
        o = next((n for n in self.nodes.values() if e[0] in n["macs"]), None)
        i = stp_port(o, e[1]) if o else None
        port = next((q["name"] for q in o["ports"] if q["i"] == i), "") if o else ""
        return " → %s%s" % (self.title(o["id"]) if o else "switch %s %s" % (e[0], vendor(e[0])), " (%s)" % port if port else "")

    def diagnose(self, ip):
        """Spiega perche' un IP viene o non viene riconosciuto come switch."""
        try:
            ip = str(ipaddress.IPv4Address(str(ip).strip()))
        except ValueError:
            raise ValueError("Scrivi un indirizzo IP valido, per esempio 192.168.1.2")
        net, s, out = self.net, self.settings, []
        rtt = net.ping(ip)
        inside = ip in parse_ranges(s["ranges"])
        out.append("Ping: " + ("risponde" if rtt is not None else "nessuna risposta"))
        out.append("Negli indirizzi da analizzare: " + ("sì" if inside else "NO"))
        out.append("Tra gli switch selezionati: " + ("sì" if ip in s["selected"] else "NO"))
        comms = [c.strip() for c in s["communities"].split(",") if c.strip()] or ["public"]
        good = None
        for k, c in enumerate(comms):
            hit = net.probe(ip, c)
            out.append("Community n. %d: %s" % (k + 1, "risponde (SNMP %s)" % (
                "v2c" if net.vers.get(ip) else "v1") if hit else "nessuna risposta"))
            if hit:
                good = c
                break
        if good is None:
            v3 = snmp_v3_active(ip, self.snmp_port)
            out.append("SNMPv3: " + ("attivo" if v3 else "nessuna risposta"))
            tip = ("Lo switch ha SNMPv3 attivo ma non accetta v1/v2c con queste community. MappaLAN non supporta la v3: "
                   "abilita v2c in sola lettura, oppure correggi la community." if v3 else
                   "Lo switch non risponde a SNMP da questo PC. Controlla nell'ordine: community (maiuscole comprese), "
                   "elenco degli IP autorizzati a interrogare lo switch, porta UDP 161 bloccata da un firewall o tra VLAN.")
            return "\n".join(out + ["", tip])
        d = collect(net, ip, good)
        out += ["Nome: " + (d["name"] or "vuoto o non leggibile, uso l'indirizzo IP"), "Descrizione: " + d["descr"][:200],
                "Porte lette: %d" % len(d["ifs"]),
                "Inventario hardware: %d unità, %d moduli" % (len(d["hw"]["units"]), len(d["hw"]["modules"])), "MAC dello switch: " + (d["bridge"] or "non fornito"),
                "Righe nella tabella MAC: %d" % len(d["fdb"]),
                "Spanning Tree: " + ("%d porte lette, bloccate: %s" % (len(d["stp"]), ", ".join(
                    (d["ifs"][i]["name"] or d["ifs"][i]["descr"]) + self._peer_text(d["desig"].get(i)) for i, v in d["stp"].items()
                    if v in (2, 6) and d["ifs"][i]["oper"] == 1) or "nessuna") if d["stp"] else "stato non fornito"),
                "Numeri delle porte in Spanning Tree: " + ("non forniti" if not d["stpid"] else ", ".join(
                    "%s=%d%s" % (d["ifs"].get(i, {}).get("name") or i, n, "" if d["bports"].get(i) == n else " (SNMP %s)" % d["bports"].get(i))
                    for i, n in sorted(d["stpid"].items())))]
        node = next((n for n in self.nodes.values() if ip in n["ips"]), None)
        if not d["switch"]:
            tip = "Risponde a SNMP ma non fornisce né tabella MAC né porte da switch, quindi viene trattato come host."
        elif not d["fdb"]:
            tip = ("Riconosciuto come switch, ma non fornisce la tabella MAC: i dispositivi collegati avranno una posizione "
                   "solo probabile. Verifica che la vista SNMP includa 1.3.6.1.2.1.17 (BRIDGE-MIB).")
        elif not inside:
            tip = "Tutto regolare, ma l'indirizzo è fuori dagli intervalli: aggiungilo nelle impostazioni e ripeti la ricerca degli switch."
        elif not node or node["type"] != "switch":
            tip = "Viene letto correttamente come switch: cercalo con il pulsante Switch, selezionalo e crea la mappa."
        elif node["ip"] != ip:
            tip = "Attenzione: è stato unito a %s (%s) perché sembrano lo stesso apparato. Aggiorna la mappa." % (
                node["name"] or "un altro switch", node["ip"])
        else:
            tip = "Tutto regolare: è già riconosciuto come switch, sulla mappa si chiama %s." % (
                self.title(node["id"]))
        return "\n".join(out + ["", tip])

    def command(self, name, d):
        if not isinstance(d, dict):
            raise ValueError("Richiesta non valida.")
        i = d.get("id")
        if name in ("clients", "open", "new", "rename", "forget"):
            return self.client_command(name, d)
        if not self.opened:
            raise ValueError("Scegli prima il cliente.")
        if name == "diag":
            return dict(text=self.diagnose(d.get("ip", "")))
        if name == "scan":
            self.start_scan("map" if self.settings["selected"] else "discover")
        elif name == "discover":
            self.start_scan("discover")
        elif name == "select":
            self.select(d.get("ips") or [])
        elif name == "cancel":
            self.cancel = True
        elif name == "settings":
            self.update_settings(d)
        elif name == "testmail":
            try:
                self.send_mail(["Questa è una prova: la configurazione funziona."], "MappaLAN: email di prova")
            except Exception as e:
                raise ValueError("Invio non riuscito: %s" % e)
        elif name == "offsets":
            with self.lock:
                if d.get("reset"):
                    self.offsets, self.anchor = {}, {}
                elif "anchor" in d:                          # switch aggiunti o tolti: gli altri restano dove sono
                    new = {str(k): [round(float(x)) for x in v] for k, v in (d.get("map") or {}).items()}
                    if any(len(v) != 4 for v in new.values()) or not isinstance(d["anchor"], dict):
                        raise ValueError("Posizioni non valide.")
                    self.offsets.update(new)
                    self.anchor = d["anchor"] if self.offsets else {}      # arrivato dopo Riordina: non vale piu'
                    if not new:                              # solo un promemoria: la pagina non deve ridisegnare
                        self.rev -= 1
                elif i in self.nodes:
                    old = self.offsets.get(i, [0, 0])        # due soli numeri: mappa vecchia, spostano tutto il ramo
                    self.offsets[i] = [round(float(d["dx"])), round(float(d["dy"]))] + list(old[-2:])
                self.bump()
            self.save()
        elif i not in self.nodes:
            raise ValueError("Dispositivo non trovato.")
        elif name == "node":
            with self.lock:
                c = self.custom.setdefault(i, {})
                for k in ("label", "note"):
                    if k in d:
                        c[k] = str(d[k]).strip()[:500]
                if "watch" in d:
                    c["watch"] = bool(d["watch"])
                self.bump()
            self.save()
        elif name == "root":
            with self.lock:
                self.root_choice = i
                self.bump()
            self.save()
        elif name == "delete":
            with self.lock:
                for ip in self.nodes.pop(i)["ips"]:
                    self.cache.pop(ip, None)
                self.links = [l for l in self.links if i not in (l["a"], l["b"])]
                self.status.pop(i, None)
                self.bump()
            self.save()
        elif name == "wol":
            macs = self.nodes[i]["macs"]
            if not macs:
                raise ValueError("Indirizzo MAC sconosciuto.")
            try:
                send_wol(macs[0])
            except OSError as e:
                raise ValueError("Invio non riuscito: %s" % e)
        else:
            raise ValueError("Comando sconosciuto.")


# ============================================================ server web

class Handler(BaseHTTPRequestHandler):
    app, password, local, token = None, "", True, ""
    server_version = "MappaLAN"
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def reply(self, code, body, ctype="application/json", extra=()):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in extra:
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def allowed(self):
        if self.local:                             # blocca siti esterni che puntano a 127.0.0.1 (DNS rebinding)
            if (self.headers.get("Host") or "").rsplit(":", 1)[0] not in ("127.0.0.1", "localhost"):
                self.close_connection = True
                self.reply(403, '{"error":"host non ammesso"}')
                return False
        if self.token and not self.password:       # altri utenti di questo PC non devono leggere mappa e community
            name, u = "mappalan_%d" % self.server.server_port, urlparse(self.path)
            key = parse_qs(u.query).get("k", [""])[0]
            if self.command == "GET" and u.path == "/" and hmac.compare_digest(key.encode(), self.token.encode()):
                self.reply(303, "", "text/plain", [("Location", "/"), (
                    "Set-Cookie", "%s=%s; Path=/; HttpOnly; SameSite=Strict" % (name, self.token))])
                return False
            jar = [c.strip().partition("=") for c in self.headers.get("Cookie", "").split(";")]
            if not any(k == name and hmac.compare_digest(v.encode(), self.token.encode()) for k, _, v in jar):
                self.close_connection = True
                if u.path == "/":
                    self.reply(403, "Apri MappaLAN dal collegamento completo mostrato nella finestra del programma "
                                    "(Ctrl e clic, oppure copia e incolla). Cambia a ogni avvio.", "text/plain")
                else:
                    self.reply(403, '{"error":"sessione scaduta"}')
                return False
        if self.password:
            got = self.headers.get("Authorization", "")
            try:
                pw = base64.b64decode(got[6:]).split(b":", 1)[1] if got.startswith("Basic ") else b""
            except (ValueError, IndexError):
                pw = b""
            if not hmac.compare_digest(pw, self.password.encode()):
                time.sleep(0.5)
                self.close_connection = True
                self.reply(401, "Password richiesta", "text/plain",
                           [("WWW-Authenticate", 'Basic realm="MappaLAN", charset="UTF-8"')])
                return False
        return True

    def do_GET(self):
        if not self.allowed():
            return
        u = urlparse(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query).items()}
        if u.path == "/":
            self.reply(200, PAGE, "text/html")
        elif u.path == "/api/state":
            self.reply(200, self.app.state(q.get("rev")))
        elif u.path == "/api/history":
            with self.app.lock:
                h = list(self.app.history.get("%s|%s" % (q.get("id"), q.get("if")), []))
            self.reply(200, json.dumps(h))
        elif u.path == "/api/dispositivi.csv":
            self.reply(200, self.app.export_csv(), "text/csv",
                       [("Content-Disposition", 'attachment; filename="dispositivi.csv"')])
        elif u.path == "/api/tabella":
            self.reply(200, json.dumps(self.app.mac_table()))
        elif u.path == "/api/tabella.csv":
            self.reply(200, self.app.table_csv(), "text/csv",
                       [("Content-Disposition", 'attachment; filename="tabella_mac.csv"')])
        elif u.path == "/api/assistenza.json":
            self.reply(200, self.app.support(), "application/json",
                       [("Content-Disposition", 'attachment; filename="mappalan_assistenza.json"')])
        else:
            self.reply(404, "{}")

    def do_POST(self):
        if not self.allowed():
            return
        size = self.headers.get("Content-Length") or "0"
        n = int(size) if size.isdecimal() and len(size) < 8 else -1
        if self.headers.get("X-MappaLAN") != "1" or not 0 <= n <= 10**6:
            self.close_connection = True
            return self.reply(403, '{"error":"richiesta non ammessa"}')
        try:
            d = json.loads(self.rfile.read(n) or b"{}")
            out = self.app.command(urlparse(self.path).path.replace("/api/", "", 1), d)
            self.reply(200, json.dumps(out or {}))
        except (ValueError, KeyError, TypeError, OSError) as e:
            self.reply(400, json.dumps(dict(error=str(e))))


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = not WIN

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], OSError):
            super().handle_error(request, client_address)


def main():
    ap = argparse.ArgumentParser(description="MappaLAN: topologia fisica della rete via SNMP")
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8090)
    ap.add_argument("--password", default=os.environ.get("MAPPALAN_PASSWORD", ""))
    ap.add_argument("--dati", default=data_path(), help="file dei dati: i clienti stanno nella cartella \"clienti\" accanto")
    ap.add_argument("--cliente", default="", help="apre subito questo cliente, creandolo se non esiste")
    ap.add_argument("--snmp-port", type=int, default=161)
    ap.add_argument("--no-browser", action="store_true")
    a = ap.parse_args()
    local = a.host in ("127.0.0.1", "localhost")
    if not local and not a.password:
        ap.error("per l'accesso da altri PC serve --password")
    app = App(os.path.abspath(a.dati), a.snmp_port, ask=True)
    if a.cliente:
        old = next((c for c in app.clients() if c["name"].lower() == a.cliente.strip().lower()), None)
        app.command("open", dict(client=old["id"])) if old else app.command("new", dict(name=a.cliente))
    Handler.app, Handler.password, Handler.local = app, a.password, local
    Handler.token = "" if a.password else secrets.token_urlsafe(24)
    try:
        srv = Server((a.host, a.port), Handler)
    except OSError as e:
        sys.exit("Porta %d non disponibile (%s). Prova con --port 8091" % (a.port, e))
    threading.Thread(target=Handler.app.monitor, daemon=True).start()
    Handler.app.wake.set()
    url = "http://%s:%d" % ("127.0.0.1" if a.host in ("0.0.0.0", "localhost") else a.host, a.port)
    if Handler.token:
        url += "/?k=" + Handler.token
    print("MappaLAN attivo su %s  (Ctrl+C per uscire)" % url, flush=True)
    if not a.no_browser:
        threading.Timer(0.6, webbrowser.open, [url]).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nChiusura.")
    finally:
        Handler.app.save()
        sys.stdout.flush()
        os._exit(0)                                   # senza aspettare le interrogazioni ancora in corso


OUI = """c-nlu%XS+}60SEUpQ1cz4^C5!x>v0;IUos9*dhrw08-j}R+lUiEs$UXq_nk1XX?2po_H+}J+_CQ_414ON&Nkhg$pIwy;`|hS%tdfB{JfVh(G_!^YZon{wN-Faa<jroUI-ogPB`@T{Mf;CYZaWYgUi1Pm89a;_0Yqn$&g2C!?dmU=Zfb@gO`uJ-Hgqr^CDP=}|ryL}_sx4hG#~6+F3@Z>#l}%~6w-aTrs5J(>q+ldG%S>+#ueKAv39{&9XbJQ@`IE;$avZ`D`FLz{=E)zfly|6Nb1!@+SF%@(a|kE$Ydjtk>532vt2>-lIJe40!@j;}9*i|OR{h99JZsPtFN*H!C+;byaH7S)She=w*9QF|O_gDmDCEOTylHJOf%!lF#mC~F#*BzaNgt}dH0FSygSd*RY}kn<XMZhh~9@zaZ2^KnOM5@%(790fDI_vneU-;a_c&cpIJ;`Vw(SVzZE7-q$h+NOz*qbSdkC=Vu2FV%XnI&w{!72$D|U+MC=$d98kjR*SlJfr?BIN?hc-Rf!e^(ZR3m<Eo{rnB);+{9hV6{E3!nN>XWVtjE_7j@opm#bhz@4c*7^qwxLi;BwVG`L#v=ytWP0-EQl`uFSNsoDgm)x)B)Mxp(p>tH^*9DSUqt3D3TMnUy%bCfrstNDUYi?!4HwYk1BD(Jp2DO1WK?sNy2P*#n~I;|<&w4!tk10?L~n5JOxP(~HkL~$Bw0Hm3kC{}%z>h^=ug^6qHIx4~}a&h81TDOSnridF?C0#aX;xf+$or?xpGU%crPs+A!%A^U?L0Lpi?dpNc)1)q3M)MDfcu=)X-tpstKF>R@32D&!d2<vdMX8?q#*nwJD>?X6AG>s$jXt=mqT@KYSUdN$35H*HqbiEJ0Vi%AR_<x>r+!-`R4}en9W+^U94Djm;QVwLoH>TiJy*p=8uPd~v%XH#On(N$@lnlphK(J)Uw%JwNnN#e-R$-{IA7c^UaDnqx?WXnT|Kq>vCDW`mOi@8!%;G52F@MF!^_qEqS+ip4HKd}j!%Qx@3Z;n%D!We9>+{Xo5h33N;-uLY5YNwr&iJ(gRD?Zl{#ILs4EBR%4kq^)=h~f+`!6~dVW%<)UUEZncIX*)Rk?)<*Mg>ipHKEjBcls8xtkTpjI1%ew1i5M5%;HlE<2Rq0<A(axf_EVT_DS4@&6wuI<9a8kw7ZKGJjJmOrfzd3+)nQt2yNy)A83sRbH+OH`E_x*CdM=F|*@{=?7>b;pKQqSF?e=VkT%sBWTE-FzO5AFKPt(|z!_V77RCUD_zv92HGcr=`wcRhv!KJiKn)%L~$PP{mn7{Y>I13U${HCW>nQ`px8>UbWQWrK`H&dMh|>T8GE+l^2ovD>!$rFPr9J*>`=Gl&ZaO>&NOz0y9h-2I=*L*SNi$kFQ4O;~`@$i#r<VW;hMn>P7Q>5LI-;ESP=Yytqe+)-<b*W0RqSqGbeqs=mK@m8zh!S}tC`Z%5%#J;<7x!BxLLx~F%VH(`@Igi>r`^1qrCYx%Cl=KE&99yDDV7sv7H$@MQ2MHzQ_UOKgOaI;=~tzO(w+N7DIFE^`BGC0iD7GD?c8w-s?#2?4sDlduBfjdryNbk)i&>ChdmhTn`)uua6&Zl;BW;vrOJx(s@zK<6+dzgC3_=d$v7k6!PoLn<kY#QhFadHz}O-{#`qu_ivAF}RD&PKBtOODBiCOl52?|*)16e0N2yZPVe)#6+Abkrtw8@l7H927;m6aKnGLhYyV^|_6KW^kN6RO?3x?afiuI2YH)`QWiyu&_jV7uQ8vHpOwCOS*qC>Heh(KKceqB6pmBxV@MKm&4N;z24?cb)1i{CwHu}Ns+Jw<eSC)69QzmTE6<1t&37}uL$VyjTc_sG1E1;SgvY1SuaU9P*c6WtRA;QFRWckWs&jmPn*}}OZC)zw=XZE<KlEYKc562J|e!tye*E4bJp0XM(`Bp4)wx$wO}wfE-qKwW@CY=2Jvxmg&^Axy-@2%cwBte8d@@Mj>~d9nFq56_w*P47!6@ND2~g+PjY!)9{)E~fac53or8=>j{n>9YV*#E`ayxb9Wo%M!CCcKuNUpTvoFk5ed?Ak>;L>8x`7m==jw@-Qfud#sYW*E;zSp&nUuWux8T!iy=;TUQ!xAHTK8l_l<~^wxxAeP<Lmd6BNJrB@$hfH<HJsW2BYhX@%3ml)$l5sH12Y$r!2;29}pz0{R58Y2zh?ZyZx8D;BxWw<)}>BHs%f|?<cqY)tay@LR2l*8yg*ImT~yo_}VVG<T<t$FhYhWAHTmM(5_Z}-wsm7_3*^*ts9lP_f_>LqOGY`)}U^UR<#T!UAK8y*({8*yyddVlTFE(Q7}B=Nx|&3-gqG+d6wm>o{nt5JH)pg-p))jytzfC^Ruu}y{jHgX4<#?VbY}H_wRyH?bb`@r?6|fCQVg4dl$?f7@_nrt9#O@?$f)s{qI}Caq9ft8B=7C)%4xF@w;GnJs;19XJ;Qq7Z>A6z~7gMPU$2A8t&coyMsB?BzfEECKGBO7cUP?9<)M4*Q$MOkotqBNJ851-JBmz?Nb?$!*K9Mq;?GEVRU4RYs_D#e*UQPc6>HJ>WbP8XdzaBu5qkR$HSywMmoAJosT}+aIU#E65)wu$+<OalP*cB`gk}zGZE)#wc*GVS>zjkPOhyrV>)SQ`eTlcF&tjq1gkC>(z`U5?^9jDJNubZ4pQA|Iv+_wx+KptJ!C$$6=gs-o$4FVL825DE6-SsZET;OqQ{;y_NLWhd6YDDqh_b}AHkJt7q5@O-3k$cdcAK#Eta8OG@SjNHRtPML*oa-ofNWbZK5WrzwUMOvSx{@j!@!jv?5=*yZ-s$-U*AfPM@wGZD`W)ja8hp{5b2LX5b%x;hw&+E`459EOWhDP5Uf^(Z64h3XMtsg<fE?^0j)8h1&!Y2;QDLN(XURwRRoSo&i4{4=?px6kw~pnS8>YnVUc;2Z_Js&FY(mm6g1PTl+zb%&whp!0D=H+Ok?Wt?9lUX7kDXkCTs+>-q5G-1>tB-A;U4y!^$~>9vPAlIjzc{ssE)yIg(Sbp{`}c&74&&y4G+vg@ASeSO!z(m!9lLa^(!lItpK_rC}BKp79`<2%-}R%(!)ICI||qV$R7YiVznMLO}1`3j|?Tdux&Q;5-idWIGdxmM>#YWWv$(3qvtN<5#AJ`QKW-S~VoInZ#ioj5htx1$bs_V=NHNl|fB=>-!jZNdZf+8=}K)tc#iFa@GqCoWNTin>-aUIu5w>*4v(?i1Fk8U0|_n!*;gcFNEGPB)p{Zr{S|56z%M&YiL*%v|%jrX^3zK3IFnRx~IW-2ZGh=7Kx-uxOSxJP|Ra&PjnZ(_+|uWes-iPCc`xWeA`BZN6`t7<HJc;mQ80u#)^d8=j4a0cwy;>X~V%rBzSQO$Si#otZdk)FNkRqf2jZx2E*hzG^fb&M|ckZi9u9`E!@nEO}u^Go53!ME%jW$?eln?EC7=;q^~#D|02*`OD$>>gThVg-&P9qV6<k&(0?H5y`-n{ZT(;Waj>KgL2T=kLF%V4xGL5?TOTByT7%|C>YXJPfyhmMow7NR&_RH5mygBuNNDyM5Ow)jRJj_{jKKteCyv;3!<uSSoLo{(0rG^?Ipcv0Ayv^G6tJEP3*^WYxXvj%5pYl-IV-nd_U&3di&#kjll+Yl8t8{-y?euI>ik%>CZkgEPkOMVQO*mG8m#eJglCN@+6Hbea4j^Q#yO?4L9BVIvAec4X@AW_n+FbWs%{M$;Eg+F?b=>S4>O?N@z&C!Q^VV{fw>j{C<Rm*>-kzI=W<SAHJK}illi;-Suuh&#Y-H4Nt!gwffa`Gz%_<SAL>ln5vnl<C%47JIGocPA(@CsrPzWZg)MW#!jc|&Dnmz58kgewe$f(px&N)D^$bWemqAMc5SX}=d8A%2CLU+R`Ee8)#hw&s)a0FJDBZ028pS!L`ks|cf&(FPE$4ZzqlI(<E!Dt_Vc22TWiaR&GV|S8&8mLsY^Ac=Ql`|rmgHI3sV3kMbB>4aW?d0HPr2R{`;Hz+kCs7O?It*9&j+Zm=13~{BDx0u`A}IUk!myv+gsBdW=bRJUlnKp<X(FXQMfcrK+9}!302^=mk)x;Q#(#=VP<sU8Qq3=#tjaZRijASd$=;?l@#U^$jPzSe6=3%Z2R>&rkPgNicpf^*}m*l$&i>7?LR@tBhs*H<kWwi&~;T7FHD(T3S<3IiL%H2+a2`MzQHQ6-8y6B?XXMo)kq<7fF<bU?d5KB(08NOW9UfC~Xo(ZPKEcwhgdm<v^=k)(!YYXK&fRn;@1h=SiiS^!yA3H;JSzoeK->bqrR|Czb?sB355N6ivQ`nO$c(4{8CpB>06)Gnp%X!Ht`&v^G4WtIkK)lS{9LB$ZmT?d*&e6(Gkg3R_Bnv}!|ye=xA~*xv4BZ<3mVRU(DY&rc53QUJ_U1Ni)Wd}5uX0hp=B&L=0oRoGTmQ)p<MYaG}|Y4Dw&|L1?Y9!)RCqoV>tveo-wT>LG#sn&>FZ>H3$yfHg|V54TlK%52B_h#1Cdhq*T);<NN5A9KuxF%IQy#MBE4_*MLNJ5`~n4H-?z*L9l;~y03L7~}mK0fzT6=+!RKlZ~jOj0%A_z4jvP{edikRE-|WiWcIT?>+ZU`eQRr5l`MkbSh<X`Ma4@~S;zTF<(ch-4)IN<wa(Pfka^vo*RW<LTjoFMNJ@ZgT;dr_Y<&Y~xcg|Fv+R&nEBZHglxQpU;n4V1`f+m9+-GaejNYUkRnWpZ69epPJgy#~wBcX3fHRxyUF`ci-(anWLr%U14>@VDkK8!o6RZ`i87awI)3!8Bx^qP?P3SQEK=nOw7D4n0uYw;_~;c3KI{QPnlI-qaB8+M5SMUf~zq?JwWu2hEsdxMtH&D>U1*|dSe4C8k9erGXXrjxw$-$UeQ2i?N3*Ed09w_{>9nZ<nnf}j&#Z4CEHbo(U$G&&&L<CIBk3t-M;?)_;mUUnOY9=e1Fl0@k!rB=^#INm{!^8mHo&%ydE5$n~xCRw)DMeFq;$oMTR4po?0JNvY4N}{mtN@iF_ZNkM71&Uo;HEYJc`eH77qf$2^S_K>34b%|4CiXCLI?dD8^e0?|S9>GO5+@=enxgSI}r=0{zRrT_fa`Z(HOcXBt@0P(k+Tq1FLg{dEA9w+p3i^JK7$yh{b6#3&V`jTk9Xa~5FlFlWCotz1)s+<~2GuEV%R_PI~`Tll;a7NE-1viY&u_<Q!pu;I44Qh1Jn_PR*A!W$v*B^xW%;xqXz_Gn`k9<IUjc$VZqWR)pgjjF(zeUi=_MjtXhmgd;Nxd2Ya(aCrHT{%h`V(IQ+E3*V$Fq+|S(8*6ZXCbA9DUYknJ}UzQ{QB=csU6W*)*YyYcw)1^a~9}JC?Zd>i`;WWL2zNTa+;x6nSMo^muG&U+0&NxJc~pV0e2zHq|mM^{Nt_Sy8mLT5<kiI^6cVb^9Om?AUaYR_E{j9&Dah%Xh&hSicKa0@4})+2II8)?8fbxc8vuKkLYC$@AZj5a75fTK)M(Aw@IhUEfbfqu)Ki&G){a2g8>o&bIf}!}>4xdjBF{r(Z2&Az>H8#T>cWhFYI5-usr4l;H2+`rJ(U8Z?_@Y?m#7T}pYn5JG*R;4>03s~vkgE2SAPuC{K{CXFPwE+&k~q{$LG_2Oo`y8D)<6%Y^C!@12h{C>j^*GFvuRLYq#eP8AkKN~YUrL~=bXV?N5N`V}opP6WOq5c-^GdV@eKAV98$Dy!|@i`q~3SB0ZW6Z}kO_gaK8vi!lx+U~=vKPmawRwq0P8Q$zsasd;)ypHG!_t&;6e&BivvS*kEJz-#j(fNDv9!{(!1gZB5JYFe=`HZn{N~O;KA~mfiD6-k0sfw%TABqJr#c$`Zu)nqSu>u_CbuA%t_WkzkMVRqyuu!Q7U-VT0w1XIf*^_#-Ff<HX!`1)l}JLuT$?c=*bivJfU8CI6i9Jcyu7|Ra5%4c>t6k>3X_)OT{q#xD)cs=JQN{`H2%{-Tg;49QscK_aEI%BWoBE*n*#riK6~9Fie&<RJdtn<wXlCYxt3u(ViCU^P3h0k>Fi<zsQOs*bij{>G4ydb7TVL{YGEd@q+h)o+i+`got)2ZKkmmvaP{6sXrmSI<C*!E>Q;9dUCJw!*NJ|05e%CZEg%%DPEgEgp^sxf&1)@&A8+p_`1XK9WG-F~uZB~5riK>)0SoG{tPWX(mqTp6K-SaQ(3^I--QhF;-axUDLphIA&4kO-;fL}317eFMy3;YOG4$)2|1u5T;B3T$y$RAVE-!gBcIrtmGm{1t-|Z^RbMyvTDZ<^!J<x16e_uPBqs0p)>`#J}>>n~`0NGO_!%uwe$>ptH$phx;54FMjsVPV&!KeATT~gWWjp&A?YwR;+h9Am9^G`V`iJZFrHB=JCQDNt?$FI&#r+_LR&SuzN`o<|c%p*gX0EaxJk|_*hcqsuV%dxV*Sw2wn_~`lMKxL7X<zznt+#uF#U$Df?KU_(knDe;V*I}5W-hLXQG~L|!B{2%^^iDQ}hEQH2mxgaJk#>;iVZA0V-z!I#!6{4Y4%0=+CVWG&6gu^3ffcqE1e|C!y5uQdHIZ3=NylBkK^+r=-l&&iGrqVU`Ysee<SW(0v#}o`ZS+HJ@bTS8FF>jv&iuVURSqN|4^I7lZED{18p-CLMo@yi=<SugQGp|0ho20bvmgKtCm-I7*3ysG$xljH+@PBz{iy>`J1aT^ST1iq4DI()8g!uL{x>F&2NCPOvL9F;eMo)f$$a9Yd7ND}J6vKabEQzpzut=#DYS&inp&y9bNSc8tdmJ!nm@np<nwoNtI?k*ejyev6eVWlXGyG>2mJpDzzw6iVx@{fHCnus#28@XHaTHTgfNs@lDIlTsp~LNQi4-jf+cVzIf779mt={&y@aBq4lhuSLd^<IJQ0ptIb@r>N?L+E@R8IQe+9mfJdJs9)OK<cr63;sA43jYye_+@EM(PR&RFn!BQw^@dkM;a6@2*p9O>t0H(Fg5$uhnKeL`1jT!}U#8|-rK;U<$7$f7sOyOx1V*?x#pb8OQRzF)UX*uZA5;aCUb0-RNYXFk68VYry!oqKRdbJQheX5wZ(0qFYMnIDJYwqid)glYG+45wZwc6Q<2&}_5uv{x623el`z`0+*iT>U~vi{)Xx+UYg;Olj?Gkea9R3YZ9?{`(LO#=b^?)D@C~LipCF@l<ojWBD>}uZGtX?>o?4hyT1Cz4cnQwmeIA{SuSTb?y&u%9sr}`yWiA**l&Fi+3;Yf)A@@+Z)HI5vuoK@wRQ_fn2dx+v^i7CHi>zH*A6OQqGGrdAP1TWN$Xa)wy>Y=*H*650@qY3Y{34h5iTx>tjQNNL=}`)=I&-67s^@f?k~oz~z{a1NWVdZ@s!DGiF=+qp8*o<iOpY?QP1+T%Oy?tI@^Kyu!WNR_;%|aV1#O_b0r=jK)M;=}mf8UH`TK<3m59%Kp)Q>Qv@fyBhVL)6VX9K`0;ah}sd$bmr|lLC>_P1QVcTRmKf=oY0}G@x{ci7NHL2-VLPte7yYKFF3l>#Jnc4M(>qZD<kRYSG;G4-6YTc)nqopemtV5GFdiPH^YxUoJ?VHErD|AwTPC&mBhLgUF|BIDNRO9q{bQnY;oR2G*<>@iKqlS!5Nc91wjYah$((80;FPMN3iQt-k9(s0vw4sY|sD*c<ibw&jtOt93(hR1P*tuXu3RP>8-e?B;YR0%7(bYq$2W;7!-@ls+pLM+Axk;52F@A#@dpDZ36M74bf0Jb{{KcA>cEK+oWv3zVOU}2P1nW5UxN2MjokZ`lAE?SXVTFh*tmEBb4?Nuk0NfS{g@Ku_Go#POzOc#;e(x=53*s=gN0IBAT`2YBArcIPbj8r!kTuu~;A{7uYq-h_F9G;_h)7bgjX*ev58oNvD_{nMq!!j<h&m%LcZo7TJC8MrNM^BXe~2VKS9tVrwFIs+-Kcj9|=NpTCi&bZhG?`(@J98kUS$Qug|M<h8Ie(*bw(^FNr~-rP*4Hj<sjIOp#CWHHI(;Q@UnP+>58ei!@|tgJB-;xHqtAAt<a=Hm~S-q2(<Dv8|FneqG&zwVeKDFJdVP!NTl5v8{s0Xms%QxFItEyJG$Vr4kf^@rOrlI;4A`H1;UWJ{66k^1cV7cx{~hB||fp>GR=m;4J{4?p9N`^zovop<UwEZew{i}d<>Hu1rLdYj4JcC{38i%&a=oxO@qcrOpbITI*Nm7G+m0n68X_UzV+6kTrMFOa3v-{|DOcwNDZxZtP5cTW~YJV>;TUiXVQ@v1r)-%Lzr#+P6xFDIXVzL$a>kB1W^M^hyLxe+n8ZBY@#3V0i<Sth{+em@OEZ0v-I7pv~(<Hz7?A<xuWdTXh%geAUP5%Z$X6k}m{ca%ufBe!r$CYn@}vA5Xd|D4Qx9D#1|>_eJDVK_GgAiT<BjfVWrJoMf{A6(AOL(cf%CpY-1SI;jt**YnyH$(IPMv=T}H<~Z<@PRM1mDU%G^BTVf=!nC7UGMzgI1ms>nJz$%0va16aC82PsJ~q1Fp}eNg)U5lsIu20Fd<W`_-sQ`PQsh<n<y*`c1^9?`w49omdbuJJ|VoVX={5Q796Bc;u1}H0OX0c17aQAe*P7HBunN7=gY*VzS|xhysunSs=gWj$_dWu&>VZP+LY(Y#-%^@erv5aI!2j!V^y{0GwaXn<m~}ui=q_mFF+FX&bG>8Rr>l~G6p+merYS>_U!N1!`?s}7!cXl%O1f(x$u^1XsTO(>IeNro}t~jULx8%#QSRWSR&s1OP3ad(4ROkuS)w?6IL=dIhf+<afvJ+c>_$%WDU)baIJthQVS5sKe(5*5OKo0$~29%4sE@%Q7Hc$HCynvlRUmTKvwZ*<XV?*X8&*pVfkPk);9BBO?fR>@_HVQU{+U+2>Jt@VQT#q-1?bB=Md&ww@DJViUZ)H&nARrq2FkRnQsRvMo-)GdYjFE5-<EuW>nnD>o^t0wt8_E{%4x#^mHs^5(^L0@p|rcTBl1-Z>PIpT1+a0_w+2-h0Rw*k*m2dHUg<#7T#CL2Tsjs3$l-UlpPmE>CfQX(Su|E)A5ZU5f2xrKdCZ-gz44Tk$h5nJ5mvus-6UUyyou*u9wEp!Kp4Ta8pTNo1Xg-iA?GGqo4c4DQ26Kw}jO4Wm#xn%e#6p^Y-G#0J$l`o?y4i+21q&eh65-_6X0|^$n(4SH^0Pi=AAi86$hei-}SKKm!UvG#p;PHML}>O@(b7nslg#Y9pF-=WzrPbg6`&)gD}17)~|C*Z)h5JJQI=G9ed=B$|2w0`R7O8GE%%md*5|Ih%IQ7t>NIGAa}d!O5xHxN7ZD*igb{`tjF*QZ;Do7dEIF>}sdW$$V~d(feMUt(?;<Z>i|vSKhjnCN@PQH)sr7SlxPUKM-a;y*9IQH-Z_nZ?GA;xS7*HA?K2Ya=uttiSF{xor@Li()T5Ru#Ya&5D>`dBRs4@QY)2cppXLDa;^7tYBd$;zzd}odfwQA*jXU1V(~)Dfe7VS<WGSYq(WGhjq0OD2@7#3ID<4J%}s+jlCm-oTnk1Tb><7ntW<q!5e;b-TbWpCS2oT{yS}wq)9RjCq~B&r0|~QQWo|+or>wboBP*RbuT*0>BIFG<7T#lkOO+YyV!ppnuuGMxMz#iJ)v9c*zI7HOrF+(`>Kpqy97dLc;S(|R=8eHOZDwWd45n|b^ndFsTKkIDzM^d{j-!pOOsq_;%nW$9(&r@=x=)wuKAp0bBFh>fZOa*!ni*hZSxbe*iH26zmb;|Pl_<{bZ?zbzxRq*iN{b({WSQ8tRyqrfh^<U5Om|?V<v>~POWOG|vS_Ewz^TwmtErWMleJPVWE?6p#u9MQ1BC$6=#`p8R(Edltk4V~&;-<q?=2XTEQ5Gi!R%|aB*tRJxN7h;#ylpig|cUiM34m{5P^qEE^<<+l9Vilkig=O(MCKvVFL}xS0R8`M|g4sgn~BCD8e*tSlS4O3CU#&lLWU>Sd-}1V6qZy6SrB0V?8G6PWcy!P@YoRJhUNZa+Srj4pG8tmjZ(}uQ0t4)p?}|k~Y*>t7`m_XkSs2lCb~+h&P4_l4gv=vWzf!OGhI%6|v1i`UvJpLR_(Nl2?N32&|*b>bk}e!HgvHEXfE60*Xs8_K7@*0p^m5vMMOsu2MrYxDt>%jA`^Qf_^|6)d4lh85rBdWRjyMw`h`8HDy(GDGkqb1tJF0ONut;0>(GlQw=E^1&$kfoL)?cWI)$!G10TMmAH-^nr2uM4^t4cP6<d=kQS2@v56q!EH0odOJxI)1V%z*s3a>SHgO{z33Y9h6bNq;;TS?u26CCwzeKsTX`X>^I+rzBTw*lSBnkPCVXG`iMhT!mS5p#oh<`KBlmVI3F!_KN$Z`Uh5+H-N>u3T-OT_1~N}&K_fm2#^Q>XeurhZ<K$V5~J+75aU8IL4gF}5i|WtmlFrjk!aNCM*0IT?bm05`<rnAA0<XQH-1nFzU(J0R=`4GEQ?CI>@<kV`2UnUsvMg2>kjw3asqM^NSr6Q*q_N$(=>D|Qusmodg2A$df<^F;(7FfmAg1V+uu61PQ8E@9EJKFgw_#wjd|7fLFukQ!{b;G;s7ZBDorv0r6F$IyT&J%~#i<%bmwlUfK1k!)C#ZH5WQr&LO2#GJ#8N~9PdFBZLPX}SU@V^gW^+lm~;MkNbjrIFuOSaw{A*+GLh0L;vGK9F(1Niy_u9Ok$MV+l&WuC7VU>&lu5;xrqxuq2TU=$cTQx=m|*zlj`sRjs9nh6Da6tC~i|8K&SF+DzW!NXSo3P!17oVWV_1zO$+#31`QrH(5$zCG*8alr58-F9VFmYeh4uXC;G^MkOssSyg2#Sc*6~Zid>LN&QB)fF&h$lvk|<Rp5(FnZS%sMk`Wxz?`UaLF6^jt^~K{3UTEtu!xJeq%1qdXaZ(ox5lx8kYeVYE3!7F4Y(=w1u_C)9N<k!sbx;<GKUe7;8h(yk%Ck|eIY;`KkrbIYS&4=5i}7A;-Upw=4D>$;=Il&iyAbJNuaD!65G<wV%^A1ArVI&HY7wtUJ~z8IR(s3=fQ87zNSx=ijbsY=k}&yE2}Y2)=yz~rkN--YdY_PA42&K&F4JY<w7%s?2=!h6N;|Vx!)$g8_HWsp__Z9CNfN5di#g@@*-iIm>NJ(N_}1~fmlcgz|3$mIHz}$$u1@GAbBHniinx^Ui?tFkSXv=0@a@<LZ`q~6_!etfOlcb0XM_@N=*M~+#3h`sQxyxUt&Re7)BRcx=AW~XLc5Rj&X1v1U-RY2|AmegJk)@ZKvyinSZIS*9MwLx?~buzbXi&Q7R88X6q|01c%6mI`Vg#$c6$=^6@E&MeWY;Z{>}vr5Mi6iLQ$b;-8JYh8UbZkZVP5l`=vK1tiQyf5(Qiwn>Bl&b*g0vL+k<0@|n)5b5pKun6s{tE-z2lk4Au`R(+hMVwRy?9V)c<CMrU!&;a5{XhD!eVI8_jsEH5h}5!PpLdOx=DKCdlex-tP7sL<=|uMEjJv<d)CxOO6Qz8Fb!iGyX39<Lm6gnt5>};H3J}YH-V9-tVg(=$$Zw$26^dDEN+LsI6Y>cXsbh(j@j{GvS2NGcxUF(QUwF~543RNyU83D+S-~;kB&_2|-ZtElq*f7@OYm*Ul_Y^z$~fX4odOIxhyRU#4Hgbx2(pc!0n$cTg0e$0FpxZu*?@FIst6Kq6@5fNZ<2LMRuZ&Xq;*_(TF528ECOW)Itx=mXBqdXXI5oS6?~StP)5t%LSHAYfki-FaI=pZ>|-x`@KEFM#yd-qGHrkKt5CpBJw3(DY%LUMHU;x*)~h|xpzP$dl&L(MuE>ZSKQ*iM^J=|IU{96h!op4lxD;&k9c%}dh^|XoOTFfoGeWISFTJ?P<>}hh1ZV&Gp8;iW#>y4Joq;7Ix9$G?M=}Jf;Pz>;<muS;l?8JBcz!W;UkSk~!dh1LY=*z>`jEsRR>o+qGq=+>5tF5t8*iL(tQC#b9oV{w`3#W>AAMS%?&T311*C;`WRaQ5hvfhPauDwU)DEcBhi}yV`F&mh%oxWOg?@=+YTRQ9ov*Vv_O2b+0eMP%Q0<m{w$1D>er5}{_H7&W*YPD&@9QipUv=#h1U0SzZrqnQ&eO(n*qzy4p;>{1vCC34>&NT~+<>x;aBy3^v{_wUV|LZRETP71pv<fsvttzRjuL6C453*Pl+0MxmZVfz8@fL>Q^IP9Oaa&c^hbMQ!lT(KG6oERV9A>00=ONsf(S*d0n}}l@1(6*Lr@K>QgLB5wnCAk)ib>##Ad^5M(8J)7)?U@KAJvwPt<h8(}TfQGOr30I13uh5T^Lm(5Ufnp|it|p>TL~R!lTFH#A*K36xH{I|{a93p!C4Bo!qZn{@5aJ}H%#82t?0AZc0M`IrXX7TmN(0LgiWU4&mAe}0$A{ajZiS|{EnCVkzArzA<M25klE0az?pSu!5R8KMPi!mV>SEHdwl#XM*l%zKPt<sr0W3lKnnRp4k!z5$sk>EdKjp_Kr55WA3<DOxX{G?FZFn4n)+8*n3A8a~YfpLcFK$)tyUu=o(Xc`QV8#SsLTRjv8IvNXk$H+j#*ZnU~=pS;`(=$rq|kitAPa)&my*u=_^3W1fCyv_5W$CtHq;rOs|Z+Pu|_=yxie5}l}x#4bLpK?TN{_Vr|N()aBn77j;2v5RZ$P-L{z5Iw2EZV12A{S00ABt<gxgLKGM(@m(k_ri)_g+JJ<mMlOJ_k8N&zGZR{$X@I#GR0vuUkj9`Xv^a>Jv{e4RtTY>*3PhM*tmUlo|wC>thv$=5?6b+um7UiR9RW*VrA+w*IsC>o_}B7z93zU_SBQxzyrQ=LCIN6b4F&D<uTxS8qWpL5$R)@!WbJfV>KG9LtKa9=-LQ3!|Q2^*;VESDwL~ARa<ctO*PtHy`DEBHTWa1*wBe0yv0>QD>p=C}tJ?hIP5L3Lo{EB=)<jPd)$)wb_nuJWR|?LGwlAlYSH?M5pOq(>}fg>#3HrUE(cpZ#iou!{<J6Ou|LaK{(DCO9j?G){^3^TjFX2QO`enwg)wnaw6RULqhv*<>T2hNnu3{Tk=aE-qiI~M)YvNtZ*c&A>-X{FAi&goN}!sw-@qy0!x%y4sU@_r_82Z`X=_U`ShSUF)^ME)C6|)tCU8?q}+NJLI9n@y4tK>$yhQN5`Vj1d$#q2YZTpX7X&mNI{ntW6(e({-_Adr$Uh+OMFtX~8G;AsVCaBx)mBFUL#*DZ?C4r9o0P`YWaC&EZ6EQTDtkaxlV1Oh>_HPBF7K1Y8I8AhW4hL(#Bz7u9cHJrvRUr73<X?(Tv5>9PtB2<*FvXyPhDXl$aji0J4j4(Hh+k^zdb6M=!qT74<{%lkeMlWLmv<VzQAkW*`Uo7(tkH1neSB0PEVfYq*dK#A6KMDUhEQUeVnMyj|JLy!m;nhCzC#=1;yEhJzkly51O{~=RRc3+23RD7q?~@E9GYv^j1-6znmPXHL=+ZcZyh-L>$kiL!bL;aj$pde{Q`^S!dUo_QDLw<Ws#f`2vKguf2pO!jucF8+{V5>$!jQyDOi_X;`pQIb^O%pAj%g@UyT>&^=y|FgLW{lnC!6=5#DjkDw0VF|_(Ls=yI|i{hqdOt`zEAKJx=wEb7CMwXeYYTYLyyed@^7=`;bIoJ_F<!uI52ULpPQHB+m99|6Apn$m}rgTP33@}<oKz`Z+8?rjWc*Ns#@+-uQk~h*-OY-6y#C9hD2tY}maEKGIJTRxg7%)rVhXV61Ff>Yw4utqdF0!me#V2yGLw+j={ceKXUThv<_*qw;W2RKC!b5GoM%KG5Q`?lh56ku*wi19H1&-eJ8B&{r*b3As`AY8QzG3#E*`g7n8nzP0fCUFt|JsDc$z(xnP>-49Hox3@zxWi&tr13GB1A^%C*>NGRTj%2`J@Dii@)7?Dj}ZTGtGpNY>!W(&xr-GGAKSH*78s*|7T0NJ(4M;5RuP{!P@#UJK#%Y#eKG*;_YHG@O3siS%MP#`_fPNNC)V#`+H<$9LV|ldHhq%9x#zPS2=Ziwf9%<v~b1T;k+eCsn$i44_CdP1}8*gHQv3ZY53VoC7=zb151G1klYX11i61iDCrh&{b`M{V|<pgxYDcBwxntQ=$OVirxTx*NJdxomb(P#A4GqjUk9fj&JjmxDJlKO#48rukMH_pIwAWt6+}j7{NeAWd?x~6{t5p|z3}-AootgoZu{_ZSrL_(Ee<m@Eb6)XT5W%oqZ-OJT31@7ytA9$1GxI`<yNVK)yoU=xVnE@`EYwP58CaSo7Lj!MGPQk8X3TUk-~Uu=b*nJ87GT1YOq|stQdz7(rt$!%DB@B5(3^N6X76L^}2;Ijd$O?c=|KT)=U-tS1;^qFu)Z`%6BYCr^exT)WNMMDW@tjT-`pU9*2RYRoBbvFHbw8C7@oqr4k>C1mP9i@!I|A^PBDTYW4UX<qt4b?XdFvU^tnarFIog{v%zeHCNC~l?%(MS6|&(RWCi?ohD+9Lj3}L8=kjZqpY@^DtC~<AmT7tXuC6HNqpZdpkfo!8tzWqRm)e;UL~EknJtXig(w8fkVxn&8Cpq(+Mi;U5oCg>%~FDAR5I2?$yoh3e-zN9OrJ*P<;`mO{l#a#gccx%D7;+UKfJu{BcTVJX_bC*m=Tf6O^4`j?KF&0?vdVll2*R59_(Z?>(opYct3K*R;ohypyq@mfgNLMkoC$0Y}~V_U&#mkIrSRRh%WZ8v0PSO_x87X@+1m*mi33P8{|~zDt|S6Ut2mUbFk*y+P!27w^woua+@h6t>HT?A`9P&-FUTbedHH-kN*KRVvIR#Da+w%nzd7-2D4Kic~{q}+-%=8sqCT`KLr!R#Rld?jWooV?f4%G@gfpFkl9DRp3D$S-mPxWew{tLhH->Lz+d1zw<JE8Dg~<sBde_bnSn^4ch_1Uy{eThbNj(Ew->%uy4XJPb@RQSlhy#Q_7S(HXZ9p07NY3yg!<%A%v~tuSI3By;4rDVl-ETs>m-g#>D;845C2?vZXE?dHO_Nq!rRswtC%{+`AM19b^$Y~ff}vx-D`3|VX}B13WfMnqXGV`_%aq&hN_xlSs@4wh!sJVHF|5$vlBkoyHq}Bvs^q@jIA`cn>{*#b6<QUULnE+WY1r3dN`H>D`?Cv$?X!G)q-q{j0%P_$+YI*_Mv1@>y6f?+dRE?RrB&{S>hQv;#wp?;dTt9PSX=iwf5BqqCAn3Mjar!$I4?ne1eWgiJF-LGIiVs5n3y(SDTG*ut<r19E&~G&Ravj1Rt@)GJHOYrEb9OeJEdlfSi5v;j&X2@tRiN##cMMAYb-G0&t0dHQ3JqI9C`ARjK8GLy2hUI^s6+r=M5|Bti!Yt8I3Cagxh+bZ8OeWw))}IuQ;tT%koQx94Y&=Dj6X!AV?i&(14U_!pMJ)LF}`vN6#u5=iTAPuKAiHrgs|9BrOaQ|zvKEA3D|oe4snWaikssx6>mV8o}Q@<1vX!D(q+SZ>gVNh3EhkA*9b0FqLX^57f?)z$);15Ba0b%Maiy2L9lr+y-koYYL5N;qCqoQ1hu<TzeCP$it9h1`^Yj+qiY2=s;;z(o}u#G4W;)EQ!rVckTv6jf10yh(TKI|G6UAfg3r-7440Z7a8A5um?*9$4*+u5NmUxH8<;(n6IXN4N=hwe#j-&mU3AR<wG?USm3M*jg3ou(*<Nj9N!}Iw{Y-s!{z~lO;`rN+lhsforq25ij$pkt9;YWup*#aSr@>pr(Shnjn5<rtNA8R}Tkv+n29m#W+-ApyRZ8)*_6T()>4zClNw);vc~4`mi{eeP4a47PfdPAqT(e`jyv1R%NvvKmM>B%U|YGC=xrpVVE9rNuXdE^upS+kmW#7N2#Odo|e!6G7eu(aN{6mGig~mPQ2dMAGxoU;<h`1(mGb_|3E;|)#d)2O#r{#L_gG?eDaK%pu5%n)D%H=|Fp1a_5tTrwYDyT%w&I!mMlHdQ=WN_$>DNAgfXAd?XTMg1|H0EfL0f6Z)Nnkkzhg{azpiHTG^+*Ahirxp<klLzUWUcuB;LN{QmZ?#CBWz`SB#LW7|kj@cc*jV&4F~t0rh+E%cmYsg5R3`(-Bqc&@CL#l!Qasxx^R5(tzd$-0)=aA>_a?i3r`whPm|#Ec;Qvu(8=`)@1lVlR4(nZvGM1Ln^j;W9b+1VPiGo&73Z@fQJlgw$}_JvOWU#~)a@Hv&CMA!04smNk$t4;>t=Is?<~dFj=WOg8bDwa)7ZQ7CV4`>?W^ic+BOUp%fnL4fQ^KJR<g$B6Qo5Hv$}1if{teED{%i0#Yii0r?b6;o2RT`fBv-l8Y<+-Bg5LaO|U2cgj07}7+}E;Y~#a+fF?UDeCnNGnW>&f){m4X7yP#=uRGTJRuF`m|#uBBqN-i2^4);67pIgh`+Tqco>P2N151S;Oj1e;okbMlRKQiyswLZSr+z((I{CIMdp|0T-HClR1OrJWjN~j*#RgsrU5^C?x1#d-B4quRKzoLVwkr(H!FKBJn2O)gJIr13kpY2bdJgY-r>x)vlJd{G=sP?uLAS@gXlzPhN&pgcnu<b$boAU+Xh_4=aDpt!vZ6)3#g$?aE+|Fo_P%eXor#o$<blkwh7G`zy|!NNF*tvaH6a0#Of-e<ZW>98S=~*?^AA|Gz5)sj)~Bw~+y#z@r3DWp(f|d!OR=(NemK!z;YPtr;e5YFj;CE?*y^OW*T;AAH4ugJ35;3^qMzi;qvMZ%c=p<xne>&d`<ni%b&l?3$c;5;Z@by<sFhKVVlaNtp*=&ktV20|L9Ljyc&LHkW64-FBIW0Azt~&u>Tj_60zSv%}XTWX0p;HeX8-57Y-|AE56r*@ot6S#H}iQ&%mOV;C4KZ%<Mhb?M<1OE0XO^k66($I#2xscz9IyHh*<ZCkV6oa)yjAKh^9g0{bakrB;apPyxTDeuD;@ZA+ZN86w<wQsNJ*+?}p7B4T(d9I3sb~1GD7tGK}b<ilg<?#GF>b|DP?A;~ug%GiQpP%$>Urr8*G)s36(fYodQ+#GWf@LI2Fb?`-QF#KbVJD{h3WH)^*WZ8mT#ql8hu3Wf3K1Yh7ag3r5mj~7eD5hvo%F8Ecr<sH%>1I4xBd9+@d*5)wIXd5Ge!<Xw?7$>uIEEm>`D5-H)w^eo~mB_+q3amw=7!E`D#d}yBB-75KsA;+!7toFP1U_+#B-)^7q#2HmLiISiib6w>CeLjW&vAVzCs4v5>dG`di;h<=vPIA3f?3R+=nM)*Neq#=A#?>+01OQ~5-k?)#@_!wBtggFeBI0$Z&h3Wd|F9s|@QUL$-{70-ag?5*)FxZlyi27ULjT(ZXbr*DCuu-G2&7XD7sz`YpLCL1p36J8$l&2nlq_Ch*dNhNJNY4pTpcyL4M7@gPOTeV!*q0AyEkugo(ANLA;Er5sP_2XWqAk84mvzsuOO@Htj2Oe_1_x`unCvPqisAJE%w_OaXZC<qTDp%5q@0l!~<Ju0MA3P(hAUt{>9m+GJNAlokIKWlUJ_;IB_s(<16Y*oT+<MBwbEqyPzH3vyaEXgZWuYc1<W0W!$SmH0#vlA*W`pVU=jL~QQ-|Cii_jd6r!*y074*bjQXWuAUc3TWkOSHFKkRX|#I`|b^)1T^tNem&ish1R0IKdK=>GG6t%K9Wl3C$B6}9^J;px(hB}_^_dLbWPs&oO~aB(Nfi1CZLU`lo4;t$laL$e!nmN$^Cr%hklLU_Oel?-*5fGL_okvx7hHPX!&kD!@LLz*#AQ&kYsvj;_gh&W<UB^syLo!^XZ_d-wyC}1RXWby38fWOrT33tm>2_K>F0h#xUXNhIPs~bD#GnL@$)2VgP6PGia3p?JbT4tP_J;=1LY~>^L+J15JiNsOO7jRO&*E$+Lo1WrCv&P}A?|Ze?`s|iuINUVG^Rrl=yKW2q5mjO}_;wETH85R$)%yLSHkBYXl0}YTI({SE>c(DIZ~u#^zeKM6{_Lm4`^8%_J!VyGr!`@`v`Z|j!QSx-#NVSwt$)UK^%Z@~xzb)(UM$oXM%K+&>}>*CowdUB)%Z<pBM|$9SyMeb!RWRBBvGICNj*Xe7wfqc`Q4&+h&T`xLxupLCjs4xZzjQ=?0ASKYI~u(UbCzGlkbo#hbuowXeqbmVqN*1G-oefzX|~E#6jo{Pm_-Q9vL2<wcEMbv*nQ<zEGLigWYal3dz{Wn(H1!#1nwqBkxylx~b~yQ`sSjrs}k1kB)>Vs7Jxch#s=mIT!^HePoe6Z?y$bLi>W1Bo|`0u-<z<coH#&Woq}{_+<g-VUgQq8&8yp;!<r7f1#m=Hc{5Ls*YjZz>8opvx_xrt@mmA*7@4AsMmJVHq~%R<LCMMn|AwA4u>T4VpA=C;M2#0YXNDfLr*KC^u?bc09U_$aeva1B*~-#X^2R|p{W=Q``aT8k(}`VVsC+SQB{y0VC?+=^5V9(yx4!SlR|G5nK<C*|5`n)e!v1VHQ|@)(I6Uzn{6W_m5{o+^7NINjzEdeXn@xH2Q=QkxF-UkK%%2g>+ToP?6GTs)9aQN_wZ#=_aRlNU`iEG)nmQz91ncK7cUJ<8BJeS>$ROplzRWA2i~24SREV=rpSD~U%oGwpo}CmIU(uGs#!0#3-~~`lxljD!ym2<fA;;!(PO`p1zA#+GE)ebD)7nDP|KQOX@W<9th_4Ay@#;U6j+iWxPzmEnMD}X$~)%7lQ3W<W=oWa8*5oFd<e3_XqNSwmwX9+d$rwgy!9SQfmk+G>u&`%?~hr70fg8fsp@Cxj*6FL&2D!IyKOA{3$EYYd4AYvcXror#o*w!=VMPix4+BfYh!CCtl2GzNr@;m8lqqz(PmZdGImiRN*_%ef>FX=iExJJume1;Tn4U1E4$sje!`0_TBF*X|B*1BjDc)>@?`rWitV#FOPm|zJ``jCrGz?=<HN>0ybkhAufXdPY%4YW&F_Dp6c3G@*mhiMMWL;{)KDe7&SLZ+%z%KxOreV8TCiCbDO`%N267!(B9XI=AKpG<d}DzD#MYS(YkmkLJ`M*K2pSs+GCCBA9U6ue<AL3OSVEN01%)7vCQ0bGcbz>{PxlW94fU%nxH)r@Uv{hmVhU*#T1ogNi7A!1v56?GS^~ZCDItTvZwSm#Bn%OiRR~=&a!Hf#?Nhd<E)EJmBO1iRQahb36yezKhoP7O&OAO#i)m_WWYmnqNJyWHp*uKyK8pr5_`xk+Hd{&w!+v!e9}DI!0|h%uRpTdr3nuGcOgRPc$qVfdThTCa_=0Pafq(xB%3_3pN<@*{N#`EjZXQRqukxl`E6+X)N$+)%$XvQV{UpwWFfF_40P|gK_Dl@?eQ9oy*ycyKG!Gp8+3093P@-Zpmj^|yRgcgA)gsr#S5<G%<Jx)(-pet*H?<YZzPxuQ^Tng_IumUx^<;VfgT?!1JCDfuOThR|w6#)mb=<E7<W3H(VvXtwziV!dz#-Q^F8piDRkmDUJ|e`ItJk*2TJ#c(C?S^wD#<b5U)0z|&F&&Jk1Vl!_;{~cJ}e#heci-y+Q=uoTy#J9fN<25Hn_-tVF|IVF{-|`y+ygOrY01Gp=#GX{YV{M=k_#|VWI)xk+T<h!Y6qc=Z^o#c1KyF^9InC2ftO{YAL@=@X%%cgb!dKJJoKn>HT{}Yxn=^tu-Z+EEnJ0;-@eH%w8cLOIA8Bf<qH%9=YOCavKn{St=5W+EFDD$GQLf?`-?C(&k4tzW(!nYJhpEFM+Z=fe~-FqgkZX>E)7*&-~)RrX^W!H+1*ww<=X^P0n)g*4)Q_3$0$z<qp4k<7u_vBe%Wiyx-g`%y++&Z0P6BK)gz<6PD_n3uz=H4=}iuLh|P7E!SQtWR<IGarp=!e0vq5!{1n$$Xt=Wx!}8x!tt%JFhppx&E1lDby#_zk#zC)-A`WpbM!KF2GMPH;-@{%2v;v`x-NSqzmszWl|roB9;>xxU%mWluZP&~y86CDEf43c(zSG&y)<pVGTfC|u_Vn|cY9PmG?u01@|$Nvj6~v%eoqb#(UcuQyyWmDzKQ8rgFPxmEG!?T<n$43|M}m<5FWVwDDzQWYKxV}2%Id1r8o6Sw9Ng1^|@H!Wq>Zd|Geu@?L1urA<9;DIO;k}i7y70D4xlA0Am&20#;Cb86*G~EJq>?B>TAOe^1*em}KQ$?+TE%>Mi8IZ@Wg33{ii2t6kl`^U4$<_HlnoX3OLe%!*YhcP81XK9d@Bxc8)!FI{I0s=%@M|NQs=WvLXhN(Q{0cwk|HpCE3#{$*?A%31Yn;P{sHp5d6wmeYBQ>L4gnQ4}Odgi*S$m!bm(6PEs3_qy4^W~^AP^VR)w(79}TxV0nuJ^ZB9gw|64LwZ`jSqZ+wF131g($q=k8JY^E2oPDEBu1g4(>v}TvUkmqwN!|;FfFf$7FHwGRquWOji5~|4&3$O_5^_Q)8^U7*n}2q$?is8R*)-Zn}=D26MChMZUZ87&$OY?yGzdv9Qi9g2qo|yn_B)g)$Ilpfv2Uc2UWf$>9(c+#oHxi?GHAZI&2$ZYOJQg+ud3V`%p984uE=u$-r0lsRyC|wRtPH{NO&%0kp|$Dla`MWGpNI@a!V>3n@^^R$OWd`Xr>prT*BNkTV+qSU!g<i&sP6BVh$Ymn3EX$v~nk;iTy2vbdHnt5b!`M2f5<2%cO>5`dyIlvyb%5y23l@E#-tk(0PFl?{Rl3^_D8eHB@L#5EB7TWK>?qJ`kTgPDdqpq<quk?R@0vEajYCZq5K0CGo`2#ZF6orNFw&}|mW_y0J>Nn{$9(itBWs@})p;)c!?SjR@1K6Xn^kw<en@4BE65kRBrzpMvHR3zjB27$`rthDnn3N53Uow!i7Az4t$BN>bZ`AFLPk^N~g9zw!KD3!ickuQXdMWLp1V`4`zM#RRzF1BK3AnPNv^k70nGVwE1%JavL%Z#`|uC{@Enxs6&+VhU4hOLl|AjP0jD~cPY1+gwPI26dEBD@4X1iTrY@lcQt1=9irgr_-+Fw}vaoO3xIDH20Sl_orxK$jRlIlH%z=MK!&h}|#NR>^ueJcX3Nq~uwV&`B0GUzBKvLNOtr+Vj6ii5qO{+iD%i38n#zjpSM9MnXG@>duujr9@0|BM{P^X!k>`CDNs3f6#pTIot;WWnZM24y0IPhG{_ZLyS16%)~H(A_@|KB$ZXwwFFQC7z1BrC1e3DnI^E)LX!l~Ujt2v0%&r$%rUy)H((mTW&oyxf`ls@J&yE!qHx5FMxL8^KH4mX@xY1in$Q#S)Qe0cujGBRSt9{+#E@a3u+1U73WSGY+vsoCHd!GaZ1zW^1!R#HA`(FJ7%1J<rKNN*N;2-?C4fYPp-^de8FI~u-A%COL9EyrhO{$s)JUme8`W5B15P9_tg)3y?Nvs#wtg&>%Ye-bc?EkPYddBlz=2C+CL=(XcEHW~eJ$`w5%W2oYDO=%zXl)*DC`w*oRG){mcZMH-Vu5aV)MxJZH&8w95(oI8#3ImJE4q(`Gavt=nbO~D3thdzK;bJR{^8B?)*C{pDo0w>!7Q|_e`Dvk@xT<K#1Eq+B6~v3SI+V7%+rU-N_JWmHAdOI1@$sGr<_G;z%Nfiky7nr8!C%f^nqeecl+yKY{=7ZIt}B5uXN{zc#2w|Hsr<Iv>=!&URz6*=&{<P(Ua|_|cGBHsX-y6_}?F7d96=hrLN}Y3CgNn`MMd34iXzYaRQb%7JnB;8T;lA$+*?A^&n6E9cH5iaMt_Lfw}X3y6CONp7_Zm@IW8W__a=$DviPw>y|dqF(b51Y&Qw*lxmEZEN=-Eh4q-J?5&imuU{JGqk9u{>ogmKcVdZd$W{19xdQ=d(H#QQW}W0&1Hq`&RAU0`&Z#K=27;0>K)t{x9_6Qq9rZ*;HEz-RmOXi?yoSts^0{-QWnhagdA`CP$bWg(E9WDJ(4Eh(4#_Lf<1(fg{2;Ma!>j7^oK~QTrpUW_}+S5t`bAN9=ssJHkf_<dmk30G!7d{ctUs_Hiq;WjOAarghd$(*+yrhz`M`LeL;nPTpF4miu93H?UAibH{SWCpn}Ke0|)YvXehJ}QVS!wSk+^HAVp`j=~2Ac2oF`gwL~Jj6Z`1;y%<H}!ahMV{HXOPB;g#k6B`u<M=%NXE$r7Uf3#^rI{3whIXT32&hLtz`zt~8EyiMR8q0eq-<_SbZKthSgdsm#2vcrbN$~gT+tXIXA(P+SRF9iRru%k_wL}{oQ>!lAZ9F?Liu=c1^r6$P5(E!8g-pGC@i`K?LOh>Nx8u&yl_=C0SAub$uALu8g`7%H)fr%%<uvS~97Btg<c#gj;A~?xj5?Bl4wH5O<cx;%sk--JOlZ8d4!;O03T{6JmzO?EQl44H?&|(9#yu6gdDfFUF^}N6sYPUy$Q58$dj--II)D790U1w+vHP%BmHp{gZKJz2l-PJAwEFK-1+mz%-x5`L$FYBJTqgbpKH^x2y}tB^xSFpH`_lpx-v4nn!K;a4rsioYZ3=p%AXs}AlI?NjcSzRv0!8l>eoIM@tdhV(g^vhVNZQ!yL>aJa*ng8s(JHOH_NQzM(I`&)Bf`S_>AW3(>pfpvD_DxX$Q9G<Jz`Jy&hLw<C|Ml@<9k`+)pi<@X=P^?j^VR03rq915HpOOPzao%14JN|HZ1NDBMgNtREbeg3!iy<cwKCRKYDr*NQE;6&e*9Bubg=^fM7(jU^6>Cs}?lq<)ZS5GTKx-6{6)&z9RK$CLayaC|1zwdHw^246kU@8x$AiigSxyUKv`b-fi)+3nSWyW)j52DaV4iF({N5n*#$|%h}UP;ku%GmaKbPdA`?N=D6Z)fjgfCYapt~N!9(CWSdtX!>*yQsg`vAY(DGhP*~mdFyh?3uV426)8=1VnwzS!UIS!ly!TT_*jUTOccmnt?}^B#v~Q*w8z>h^k~$Zs)S<OSh+bOSWe+x!-^QQULQQdleCaVnw^pFy&wJoyN*3d~)$@<BU8O%GEVQcDeg_9lzOO9l#0j7VM_PV4{tGw$N};I?g&stU{JHNe>ThBIwef(}-}Zs<3PFAP-Y3h3+9RGrP0%0QbtvTnnX{Z+SoUAk$=|km>f@O#Jc@RBHi?!hAXd&8Ij6ErDvpl&RD;O!yQp|@zX(e+dV@mepB8WZr$U^x0)azjmEF^4g+z)8;O~R{-OYZBB++5{)9)*ZF`w3^99-4SR{;K=U<VNXg96itwc*Pca!Qo~)Z85OIy0HQi#OIEcsN3T9rIEI6k0ww{1czZLF9=UQ=C}c`(UqF{scSPW-fRt@o-z)ql1wxW6YQ33f*cg_cR~1)uL(vum0rzE}+u;+CAsen_V9j`tFK$d)dq_zO0n}o5)S~{Jb4M7XS174Ed(dBoAXj%Tz26GuknrB87H6Kl><`SOkSi!Zr;dx6q2z2th5MsWXyF3owA4OQXN3ZT+-uG(8tkW~7alBhgx%t}~KHXIpJ{X>C!DMylva^J~gq8;3@l7+aY&HnA-M*=P`rRui9@(K6IVNg@V?NX{qaS6EQ9NE@*9Q@M6sXvB!3N6ZA#Vp=82fD(14=)jmpMtmZBUHk6oS13Q3?Gs>=Uzr;u<fXQgvH`s^oS_>qpjO14;1Q*=3`MX=1OdeRp;!%J$AWkduYV?1D~wP|9IbGRXzx&rDwaF4`*b#gNDQX|j&N*d@?ESXe5w@nP69<+t2Ga+2M-pUen2y{M$(0N<gkWZV!IILN@>ag6vXuh=l~HTCA@i*NMs}Q6AXdxP8KK3CM5mK9|-rolBIb(<PTWOupvOgMoDG~Wg&Qi)M~yBKP|w7=m=qN(X0VNQN!Ru?^rM(gwQUN;$elc4J$8=X(m#A0j(Mt(UcGuvP3t!9s^A2n6>!v1SJ@$CO^i)gj|Kjz>?%CspuAg#I+?!Co)PWD1=N(%1TV107Cp07$R1l9s83FWS&xzsO%9GO6<c>J8yBNQ+|1(-%(b8WPCo#B?dWh{E6+*ikUsoeh@NL@sz+eljO1{(KoSvv3nphWX9ks7C9g#gn^1^N_7p954ob7M2iVz&-GZrkY=*s0^k-BQM5O*Gk6fxFc9;JzDgT8VVyFYC>@v=mTIn~xhjnnGw4)eZIdJ-r~q@BC@+01a1UlN8{Jm0EviIg!@pY#l?Q2|bRZv8wu;ebmm5lmDQRV_azLW05fsL(5xPfaCE!j6`5ejOz(xQ?so4JTtEtgM->Fn541Q2rlB=*2nBk2)0+FKI02%<8gq(>tSbwvED8vCaEq$Sw#lZBm`5a+mpopcwchDIG2byfFva=mG!5+9_OFaqw)K`$)h={!rfCbTBBxWIHSrOtzDadOeico+p*mn>nQ1Vei@}*=%E`z$XLb3~F66Gq_C)^VmhE_od#06z207{3SoPHwjbs(QPI2$m9j760oSp<JTlLZN&GP&TUQJM2T@DTAVz`nY$5~`h?0UMe7of3G1vJ=Ec=o44c^dJLFl0v8{fg^=@jZ`}R7JU_^h7J8lm*8X39vkqarP|*k6A|h_upO!5+!Ij>F_M@xDG6c`eG(yHO&oD0z6>(X=wG^t;mSKSl5v#WI8rt$I0t=<+olF+qBI&NG46ot5F)D7RSZQ+hj15pI@=$UA52+;%z<->9~VZ3S^`J}a0oH^;?-B8ao|^NF487|9t0n3gDfNxU$KCvG*-GB6h@(T8$o`ugwWEUIUrC_%h{l%1iR8!CRwC;0;VYvQGQD!3Z?`zqeQKyWQ4@v#QM8YBEELJgm;w%0n$-G!HSa5KK5+tL>a|^C8rkgMwt<?Pl-4uvJ0F_d~}uVBtbipjjgkUk$`H0#ARaeY`KHLE1;^f#jma`63Sd$7*I_Rjlqi$=|B()lO=MneXFF$cp$?Au@2QNOsCZ6IGaRw0Yu6C5(O<#FL!HNzMdrv^MWOYfh^^V#Vl5IDC0ngA4`NWaWU-&nQ>Q=EhtLWm=&0Tp=-d_^>?Gztupb&!HSh?3$;wk7m1&V1hjUK2~~rw#q~g~+DV>B1IkuVFN~;}Kwji>qTC-!j72&}JhCLO(~T%1V2J>^tPLW(<8R!7{4F#Ntyh;r02Ygvn0>dDxL>LinLc<wlaFmU@B~393=T;$jP(=nDkU+X5Zm(B0%`dzk>7j;8L8-Kq`cC-(2r&OsuhDR^N9D?E;^b|qTZwZc?h$EP7(wR(9G<pc(q!PB!NN%nm{eWS%#<n7Pp@E@1i8&r4c_Ncq0o$DV}217@+D*P_^jOQX_!IIcJ>EDS%3<)a_Iy?k46)OG$)Ir&45JH5s9lY|I0|?WDfIg{V?+JA>3Ia*3y;qL@`iQ!Sn|CZ<LigG3y|q+&q13haa~0k0-&5Xmp1L)Es1PM^xWttd0}OHwW?g&h&;nZh9pv`!LG1*8tGN~{Pz)C|@gMf0U;Lp@OwTtjLOC0+o?h<W>*%v5+XQhXkevJ^G1mWtq*dpa>S7otW>#U`7x9jN#dVHjp#BBj~a2IliOoHPTKh2VXnGE>AM8&V>JR1a4yH0dxp@*3p1>Tmjsl6Wm%jM2!li)V>-OD+LmXs~Bv)X!`KFiJ#7rZ_SbBV<pa-Ru+n4Lx)wj9#>LDZX6RBODaWnnqkrh*}gWpns89=CK&<M6z4}Sc_g6P6D)%P*lq>=~9wl25DR@jS~D?+5;Vti3*JSw53EY0WY>4G>pju?cG8NlP@KsJyXgmcZ2CS72iI4%4ro9K`*K##La|3t3>wWM8Rsq^MqXI5%|*}fCq9HS2aY>Gy?TCBa5<h>N#yNCp(i#i;jm!k`G|n<u0OucA`ZPBT6QcJRBq<1<tf`Q4+JEl0L!bCps)L*m<GC)^DUA_awy}`Gs=@!G!|}K@IdzH^5MhUfhTX9@Pc%o=iC(g|-crGJ~W-$7ktd2lza4T$yXTD{=E+P?RLJX4<HVv&eIq7(il~LUeK7*f1b+%En44dMub1$c|P@7VUzrNXd>xxrm-c<A<b26o5j>%`=d*$F77aQ1pHXXq-Rf)rnacZfvCDKqS}DG~~i=`3)!$h7fyfaW_|`q<XWz9?!)mAvud`Ehb_DJH+b=TPYr5h>duYL<B_z-V~-Yl0~fOl(E=IiK|!HN-t-H<1DTe2>$R(wF*|$J((yX)Fx5NQfVO|gnS7u{#c$<h|iIT>R~h|cD2jpjtUhgj1Z(`s^_d<xSXJn=4+9RPR=UyfAlSu%p6|R3>2}2gB<r2FiI}B4eq!OftNSp!lXnqg7T1Df?Qj2DdG?EBuc2X<u`))tC8^{*OzuxqNgL3VA43*LhX7;5Dg`>PH~X>t&|l?lyu4zr<%xMk?u;;mWwBqqX)kuW!36$289frOuHN;uq$hB&?G!njFi&I2MVX86om>inu$G7x`_t6j283*qK_+HUpt{A!mt#IQX629<PP7SN@R!aNDpv?>_scWYhB`~v*t$&kZ1&J;cqwz3-tiYjqCy@5K5jru$U#3jABZxphBrET#xp{!o}R7-y|w1TU}FQR;gqW6SB!YaZxoY@oU2^j-6I$qk=;6Ss`wWUM`|t3TZ4@JWx@?KCR`LGSih=R;eD{NxDl8<jfXUyeh2Odf`Z>0~3@L8-tiDG4c3Y08b&R8LmO2=ANvWMhVIi#k6C=px^lxSSt0mh9|0PrN8qUPa3PF)L1;5V&BR{CyF>wO(%b)DANnY4pCx*R8n=*TycJocB73F`8trYTuMgr;plldL8a@IW}&N0WuR(nJIP^r)R8Hm-!&PEXf@EXGmGUwtrc#K0xUL$8Zj-y6>)$BPN^3oXQ}zi^=N}qq<A}=cv-{(gx{Hk00D#5Qfj@WrwC0%qH;GhgNT`ddsz&@RSXM5hdQaUl{queHfh@Ff|4OdDgJdCYW&Tj0C7Cp0nH(Mfff<dFc2{vgdGPJKdJ&8KjIQs$&4&DPbpjB{DpR}Af|!_fHo2Bx>VC@$5K>V#4PJMaT7EF8Xgd#^gQ%C^&0!s#i`D+>QRFdEXq<DCzOS_g;1Gnk&^F`ucRc{mu*WU?QuthfJzt$@bse?%imw<Z|p>6jR|t>6m>jMk_WgsDlL!)-gA{)20>g7$dW=gg!P3OR>?S`)5}`y6)d0x5C~doL&Z~|YGH<>ZE_9Fscc-r5`dEzLLdH4od{YH(U9q5XTg-iGDfrr`j|?D0Lomf_z~8^P>P)##Ha-&o3DnV-Di_^lKtpdWH##;*AU6fuV9a7&H#$4BvnP^?W`>jttp(1H80Zy<{Jx$-5JEJ5c(T0SS12w(p*^oxkg@QA`eI()6^x7Kw=mwf6#l?V3ATHWXUjq%AwMx2uvhxk3a-83s1#{+i9kf*2AF=BR-Zpo4%>XiH~O0!JRK!X`~4%s$@#2zu5tjQmcsioolc~prN(=c-#X7lp>|k{<J9qYhxh@Ry%8`<b|{s2!j*-3hyzd03LNp-UmOw?ks()(q<Sy2QE>4N7h2E0RRFg)la%$t+JCA!XgKpgjL0UFA8uc>_B^43UcCa__#SMrhWnu&>leO*_nb8^^rNuCb%kLGZ+ZLsIfH|9SNO`DZ&cNh{2BGZ$K7|1Y+A`c?DTB8O_96Y0pWND}p?!(R``3DFs$8#Nf;>nM0WWm?4xbXV~r#MNqOi0SOejzyZb5*ES9)87Z~xN<l~j?L~>b29r~)J20LRskwGmFkwxJZcNlG;2yhY!pMT)!|7G))4ARWU@DZ+iwha~Mu~b|3nU1&0|VwR3u3FXCPDz4gQXTdxz-~R5e)-QU^i<oPb~JbqP`RW3clt<Hmr>c8?ijs;tz|(jF>9iUg;r%s;EKPY!yL;ekz?CJ%WfjhE=2>pFv_9hi2kU*500#wv{KML&)2}_TAtt02TV9NT(TQSt`%7Hlz@DI#(L;qB0`1(?g_>K()e13l-->{1DBJ&B)z!EA6_1cy7e9j-g1Zm<&7=@J3-Je7)G-5%P^<&uZ-etXLtUO9fy7W5BBnj8O??lZG$bT5&-LD8kLiIB2zGif{vENQnob>ZRf-38B%FJ<v}aseO%jBX}fBs_4wMkP8Q8_=lQgjW8!cBTk&lP+wC53O5RL#aP#7Gvb(F!l4)Iw_v>dO^_4UOUP1|5Z3~2VFqBQXoo1sIvGwN-uxYDlMLZRvLD#+snt$Wxi-=jQM6!RG4rrl3^R*S313>Sw>PdWHBzfRbaM4lDmrFSVh|`J1c7;?K%olwPyCnzMQq`aM#I6F5_u?K0aK8WVb;Y~CD$erP6YR`9#FEk5gT>HirdmB0Phny*J{5QC&F<!HbDw=6aqBAs09aNBM{qe2gL=0KoR<UJnJ1REks!<zd~7V6gEVTI%)w=DYP{JB?E?%#e@V3fE*##EZN$VgwDerru%87N+oY9x=`LpD!4Wd!AO=}sV#MY_b4-BQ_xG91LC?=6e8nVgF{aOdZ(UMLM#$Y+E!*Y_W?+b1bP5j(j&?)P;4+tBjzloI?5nrE65unVCu_AJ8RM1wf2jPT9qkogPMholJ!iir<ovf7AuW5v9B_QxHBsb+7L~m67-7jE6$^{qc18xF7Ko(A#oFF1e7QmDhZ0y8qTkfGqu7jQRRUoSS;AbpyEpMXAra6gPt;zhR5)yWO-!gBr%Jl^MQUz^J5n;1`+8R$T8bA1)mG0@JDP1kUOMVrJI8u2>D9o*2%2I`ln=jT9s^Igw|1HPSabOA6gBeT|_@R?Ifd3ZAuy1m879K2y>zj3u!i>DEy6GXO!otBOn27Dy$Q3D>MfvZJ-WAPeg>XJp)<<DxgZvRwxLfaRvWI*ofH?TT3p7P=R6^BAr-gxf}cP@plV6O&Q~llGZ_B8Gu}*5-?rihLLbj7(@nII|Qyl+?N=OFLMV`#Y)6|67AX2i5i!*R`A7vOfxzRH5EJ$eX<Z`d#b;yPS`xTQ{0W%N1!@EfStA%qMm?P?n5VV&(5)V4Vol6P9g6{C)VqZkU+hsP-tXrtV}9J6ymJ`R>Ra`7bcOPXq$Vp2q;lvu*TSjjS^@9<sNjJEx%w(V_gE2L1xF2+*sB;5v7t+6vy%{2w4nmpC0g5RVv;SXGBV99S#zqdQN&02p5hL<Tcm8wZq@2G<0R1=^7bCxKXt0wAjqGuTo>KR&&vMinl%Y5hEBejOL=)@`Fnh)O8R#WIGFb4wLw}4=|7${eaXk7o~fD<_&Er0BK~KD24~;52L*Vj_*$GnA1B~?JLdg&2G*|lB0FBJHdYHhe?AwK7QS`jI!Nz(>}2RzJ&c-Y<EjMj3g+9hVCD{qcI^s2|1YTPV`A8fNoK?zkHXHJ#PDy>V1%wMat{C9j%SCuNE2XmPI16#@*(&)uDZ;^@n-6OEFeB?e=CacLEqzYrE3u{W!L`G2(F=J0ccjY+J@M0u^9Dd>VlX$VYt!DQ}0aX}M>Ww)*et>%yWPBPHzM)c*IYm{>iRy?L9RVsgmJG6vDe2nI+bQ&05y3@q@O!h6;}(}wo3gC`?lR?x8>Ddkm;NQ?fLMWGP=b@g@ir>Cdn6V}AJSfCDKF7k)#J|bVi6zkfjhop*()4^f*Luy;et{YKQ?9wAGdQ8Da>pq24@sa%9{uERPN-9^2cvcdB$zfzD%Wt7bJ=K5r(PdHH+0GA@MR%39XQ6kRx7uX}Yb6md27(gdsYCk_I)F(y5Y~Xc3Jl1;95PGUor6h<y9Xr|cSfzyUI{34ZKS?1C~$N%GI7<)*+EcIjz+`U!EQpS;Nx10b}2xWZRRrVdl6~(EnK?-%1}!&)=`ph>jEF4PXM-*+Kq;#trB2@wXNVMFlOxyhQ@}9kH#t1!%|FPs3+Lln2;>o7<w!y$RE;SF`Zicsg>}|T*eD#2cLyGfXGaxU}I3D1_PMMFDmuY$?L`T(zS*g@$`xwh@=R`D9iXBl)})Zp|B%-N&xFDUM$n78qmN49Z0kzz_l65z*Gl>A!eTSjc9QsovO{>xAA11Vno)W!~GHr-_1OAyT)D57J#Mc4>aOM{-`tyj@Ld|OJh<Qaj$P_J+s*E`llkUoWiiy?dtLH8mw-MI#n#4RXYE})E?(N^-Zm?m$h<EUJldn6$rLA0<y@qszSi@>1UA$ObKT0W0O<GSaZnlEL2`Y+eskcZMPYC?-|D!b{f+6$Zn)5`vy8Y`twcnn^b7~+<PC2Y8wu(iCjA*-NNyrh9*<dlEV(0Bu(sk*cy(^eU<k|+l!9mGKfG~*!ff#I6ez7hfZ;1Z?5wJLF7?0M$iv&(t;=0t{5ytWOc~#B|res0uWbQ(Bav@n*;E}#&#Ix@+aYN5HTT`dL)k$`JjL|@Ef2YD6j(nS1<%Nn&RQLc!KK;v{_!(zxJwGi#SNUW0p+M+{qN^YUjvL+>(Ld7E<M3BIw>PaVA?8`M3T;RJxC@HmUMOVagvCe*X@ch14yTAwv*#q@`W)a`Z^+e0nl4f*rqzIgc4$DjIP8xPZ)g;e)etiEvn5)=N*#LIi_){&8bDTZft27;l5bE>=z}p7>g+rE6l++P_W7$W{dVnb<-63iyR^uTytqf<j-SH08~kpeak#wa<-}^Po3d@4N9IJyRH&yyT6cJXT`;<BIPGY@*5}=xZg8{l?`0%WQz;Z}(ld=dxB|wd*yZ;KWKIU(|49*b<;AhD}o-ls_dF59+@VAc-?5R2Jb{j1Ka5Yom{~mPiZG@|p;PJkh>%s)y+vgD<z|tiI(wr!4eGp1=KP>KNOvUKh-sw;{*5uXw=C7#M@ZKFD5Ml`FfFT=i48_?J=giixG?SlNd59trOjQKuM24v6#$ae1z{nnPkkL9y6B@hE7w3DKXf#iFp?3jrfBvMM4w_q$gQwwwf+ZLd>^V^<84wjp|H^ouem@v7jpb0&>m9z*~SVpk~<AKL!|f<C{^mOa{Q3&Q5@$g@htO3dbH<7uP@w!w;yMFo9HD7M<-ht%$@@{jrJjfeoPwa4^yUzO-V)~|K-_dwZ%-^4Lytkhxy=t&-Y8iZ|^Y#R_0Tci!7W!0D3DVEuRuU6I^i!&++O99{=U<Q~Z@iN+%H&XgO4)jbW7=c;D-C#rG*j01~U<2-Q;V-FN4@C26A418p0;eM}0(gPsbc_^BNCp_9*tUz2w@|PeXbX8>q6Hqvwp4nL!^4b~g_j*P7TGB(I@_TYH-{oxGGRBABv#2Ur@c_|bme$x2w7uIVDCNKnUgTJ!Z!5+JwP=PdV|J-R-!Fgl@fvfQX2ycCq@%sKqyO)sF6nd(pK86Dc1&r;sxUwsX~ETIU8#&{#A^dPbw#EqwT+h@YRusQc|!t+|0QlXNmUu!iNe>ghQhdCe(@z-@@<|jE98_{^7(OrYj2Nr3wqh;Knizh0n{yD$6*M9gL438J-b3z#7~LiAKl|WYH2!ha$%iM#0Fj>SWK#@D*9k`g`@|FuPQ_cg&2<#g33AQMTfydeC+S7~0MsSn`C})06|QijyA(YAPb1P4(2PtaLMDa)TxD3vJW5cx#<@PwktfuaF*W)q4&?b~osxw5Xb3d2KX73NmrGww(kzSRo3eP0xrz`@8<=hZtq9D;3Wy1%eg)2`0TSp4cqvD=ko7Sx&#mImsnm?W%dDOj#2iu|3MD$G{m7%Mhs12EDF@eXZX-z+e`fzQX3XHd?YH+kL#UGvEE5EuP|EReaw>`SnN>LJcs-eO<r*qiwv_ZWIh3Ye7CdbvB+!5lUrm9M=DkH^$bQ+1m?dm91(oZYRn-SF^;wuDjbMb@dbuij8spDaMNrSR2{VWA!h;heI6t(`#+aXoSL*+0sU=oB8Maq!}PeqgUH}F$<*<8^Y!h-ljL<@~w80*gSd$(z72)G&7|yZ(z~x1N>pH(5tf?{BW&yaBl5dWBqx<C~~l~oqfG@5x-T|n-praQoXGfccTOBIYt0PW2=6<w?n3|?Tv!c|4nzY>yZZirV@>8s;nyh4z!ENcZdOhuLzRXwxy+=fZA~>;?wQ&NeG(}0rsZ5UYQ+Lu3k4rI@<S~<#_oH-n{PikPK}|Kyz;y8-m$%=t&kjQ8I1%yu7IP2R^mClGdT4?$u)WEwdd*o<)({zA-!V|NS2)q^6NK8QGbYnD<QU!V1j%)vN232*tH@)xM(LuI)H(oUdBGX>5SoLFrFCRj)?)cjoPyTAIgZ3xb@zT0Z`kEx6wggjdDAYtPbtDQ_4Wl!Lu_wFDvZl=aek^TqF5rD6CTT4mcu3lvO-(M#}247OW~VB@#hq2FIlW?#PdTLvkMiW=pE|2-H&60msm8@=FTV(2lIU^Cy-m3x_+N*8`n#u9w0wt?$b(J7U`CV6ueR9mW&o^<nY4iG7j={kG+Tpak?jRBpux2%+}EZD%;Zi4AMHW$0SVizI5-)=pypReB<B83Juq@7Rf3Ccc;7`B~1u6Btep*4(E?LO*9S{O73aZh>n&tGvq=bdF>CZZnG5F%yfQJEI8QZvw{l$>M?gYf#3b`$)6^GAn<>-CqN&ut&GPJ8oMm4w}X&WgU<PUxK=#}CGIAm)?tO<DCGFCu|XI~7&hB*RW!Rbt&{<|$XNPp|02z4szh#AIYD0PJNcJ}10&h4|iH;I*v|VJHGu5@lPwXff)uWNgZc4;11iOP&O{w>>!Rx)l?iq$9%h7}_tZdrvo~HScA+f+18<Bx0+9%HC=3@W_s6fGOFD+UzDaJ|gjUZ{7f(H~+ZQ)(E9k=$F;=0-ch?LBYh@B==>@Miz^zqhBhtDFp{isKsHH9dbu+OgpW%!$lF@$HUh<WdcL26dEzfYwKo~uN<l+IQmPRM2V#{vN%3z`x(#qCb4c?oc*JxLEhu8o?cYxmv+JFt*BP9Q@6~(tz@8`I{erfvefy^*jf;yT>$CJ3)B~E()R30v<KT0pcPx7LL3vm`ecildIp}<*KT*Z5Su~Lzcwb0-y|*e$J76pt#{dO8`-ut+s>z8D^KI3d_?d*{uV{i64R2XBq`g<RsjTPai=VL>tai8*PB$0Q7`Z}|K5JF`sQ2!3CbRs#t<TcxCA0rtXP*h0mj;9T6fFmEB8c!y4Q=crDSEbxb?&$tkS|SqIo$;%SSY~c)*9HWh;TfKJT&;v6n@87#<U|k?H)qP~cK2%~1envNc>kEBNb5v+cNhUs#-8_VLY7Ne9w(p6Iskq}x@neK>aYy+3Qe8C#W=p!T1zvIMCBrUi^^ovKJ1Y=OF?BB8-EKA)6WxJWlIPk_W?0TH|u3tRk_mr1mkJl#uQyqB5sPzn>s%=ddN936!b9#$3SPX-Jx&F)R1_eMp1iRcY7C!?$K;VtN>&!k}j#G?CaDYa}CsxxPZjvWW#?-gt{_B5g#4&CBjELfrG5%QM`x`te|y{#ig8Bd1CI)@KRf0P}Zrw{)GdT7@l`*C9|pVugJM)*=Ch{G6Gm_wP*PYlb<_Mq!il9P}4{sR%64qTD}9U}nUydM{^I$X<-PnU5aMwn($aR*2@x*@uKl>X=c`_KOqd71fP)zFR)=?`g{WxQ;+cXgE&N&d>Jl!B%5f4aMZ#!-5|LrRhB(j&G`mD_6_)=KJ{DqiYb`;cAb7PEJYZ{Ezy>ji;<O?x}#lbj3_a?*ftx#QA9ZHNxJvsB$aV5$g+xFdO|g^Vm%cjFG_xKUI?oCktuJBimtH4r{4R`Y>x7#W3;+^0O~$REGAxWa`=SAN?eL_w(oDoUa<Xn^-{f}7FQ2)7vHyE^$Cz6m{;PPRBs2C&Uli0V_H52kQbsSIr-A`s#<Fm4|1!h!Iozg4_*ZK*Hc(l0@xvXUOnYF)DC$pFOJXQVUTS;)nKt%}|I(&aMwyar-Jhs&c<2HhR{Gh-h--mk(6Eh68tzlwH&C7Mand`s_3@JzqyOB&i;Zu|2}c3T!Y87?pq5E51hCyJCs+}(#t+`%B8$VHEdgUE52GDx-HKfKjg{e&Pyu)IKd2r9v)PTU1S>rE4tqsBMIk=s!oA=zH|B`{|YbgV!h;i-~3*OI|fi#H*|9c9ue$W?KEaxft7dIH<egpNrL0}g&n5~9CS9u+zP?qLOr64r#{Nk~Yb84#32d|RfVLd*`7i#(OTmdX;u1}ZP3b2zY_;0l(Bgg_y*1&k+!%ol_c38fpK1vVYw2V-^BGdH9A8e?%dYr)rtEUbOtVk&fUD?7RpKGfA_0T9qF52aCAY$2o*%WMiFB^fyQc94uv^n$_f4%Q;=HUe!KwJnc@wOzI_ruM-iu<n(Us3jMu{+E)pO={A&^*>KSHeTAv5CHf)TOtxhk3{x1d+ieJzT}C)n$Y%$)uamsR_z))@(q03;_M~yd(G!xsIx|w`&MZlwDsvX`x~~nDg&3L#uOKhGe#ia_PfAZNSA76KK;QW#X>X?uG=@wy{{z3Gl*KUw0^4`BTCxVNib=pvUDVZ8~ql*kC^pj{rtAk{y+(aatVIB59Ga6Zt8C(5e^YOPP<K9WCfw4g!pgY(ucJW1O@_9`9_ECBaBONlU8j@aR7bsjlWyPV3;Bvo-xSOSUe<rWYB#s%IxZGLNpQPoxW@Kq3TF@Y^wB&3>WO1KNtUm%)Nc1_zLyMbMdg{)Y%H~LcyVJSC(*=O>36V@LN4-lZX;ZS3j=<K?iQLfzH-nL{w<VkLUF*FmJD|NtuE_UCT;&Uf_eMr}!%=QnF69sjyi?-@Jk$S&l`)usz3Bh@5Qu#98(AUNyzj^V&2M#6V~mJ+FVUe<DD8DeNV3)Ntou87GWGj;d!-(kdfXpYwS~P*Ix*EzRraeL~8P&1ug8Lz|cx{aFd(Xa|H~vwA!~JlzHNmAWwkEUM*$fLf`i&)?QyWvmo>%EW$t7BF}s&cRG)LERa|I+<+$_0LSqlgue{#lI9-uwQjMVyi1*@lvrIrrP4a+}5-=#Tv`^@giM7EJ3?P(whkS{s&9*{#LgqPw5YcUmhzJLGM+!w)|;gPJ@#CsPOc98ah9!ncnSnOs`Gwl~U}=ntHT_GIAB<@T1(R4+J!$lf7rbt4rzAZSa0I^*6pCv^8R0+deBk22_GVdYt9nGCih_@K_5K3TwES6v<U46Q^(77mRYEswTWqsl(VSJ4%Ze9v5GR>`kTa5$;2*0q#cv56yO^WH2RM<Ah`+wTQ^$W~31)Eggz1MbQ(utyEZL+!2+Rh)SD90M})%ptlqVf5N88;1W2Ta4>~Sri?TeN#dJX67g}eB&N#iz>Gn#kI*B?T@k7n<gbD@>nkf+R2Rg^9SWhXFIh#}EJ%lnyeFAh+1ms~5%YwfoEX8TBB}*1E`NI`^ZJIPfdt>BGEEis+G{(CktIXOJ&9rvS4v7y_8fyfS5hJmuNb?uBRDZchv=(u#w*rd#H+X=1PIrS&r%xIG6kgkcnN$Wknxh=jvD9V#dwB=R&Zp!-;RDiYK%W!PG<`-&Wos)&<qv+1Vc-h9u>1X57eIat0XfT7{7DA#U&af`qjr$%gq(uMOavuctRInT#e4g!&zfKo<S=wI%pzKd8+?DtKa9mNU<W8&O#I%u_+%NyuZG>IB5iLwTB?~%A*7GN7RgW?Y=FgM{hBxJ_(@n7OC+$z>(QI|9130<Hm3d|Mlh2_fNHRJ3{pk0>B~a;h)2c<MHH=5-gLQ*x<LLWR#dl2!Q7!3=;kss3S+-7n2LdU!&9W;l;&{+ItiLYxKtO_+&hb&*0{m_>P8SFJCKV0uK}k-BJ`5#emA(mXTYP%hx=<UT9pub&kuqh`6Qj{pj@S!kh@26-zZdJHI*}(*Gog=yqp|)8XI4nO|b52fw%;!X~chR^4_snl?t$3m*KeF`G_J3$AdBsDf;z1g{r<gUV(TJ_1AI;@wmq#23QDp&A&-AwHlhY@EgzK%to5&2-Qy&rU-IsdMJ^l!BcHgE*n1W(zKIs?TsXKN-*8p1(bMduovUfi5tg1N||djwZvPt|#nG59;Tj4RFIp!^Hx^_A%EwpUx&j2G_-WF<C%CZ!3M;a}!>I57n5B=L|_d69VFps;l|v6t(PZdVb_rYw7x*hG%Dt+tJl*vbc8Vg9dXnysi_j7vc_6nck5xz@7IV70;)Cb9PO4pPyf;$pT*Yd0bDQ;#!?0Um?J4M@OfD#lsgndfylyUq$ob*_*^k`^39s1o0Rpk{}*}dzjJW3*k#f6XGf$((}`E$TC3W*J~VI1Y!@5adbJA<Ay=1%YXEoVt2{k5gH~SoukqDp4nM|BovyKUP9G>@755(u3%3(8rke-UTCg&JcAKYYIj<S1qEZGh#nm;8b`4GY#Q=*u>Upad;~#+6{i4F>u7wm^A8>DN79isLjCAHQxCK9(c8xGYB4=`AHkyV!4Elb6OU+?68?TSJ{i90JMn|F6V!nx*892)=_pGpSLG0gf`|nHHoW`i;H-F3z{Z^vb}|Y(V9(L!l%Y0xqvVL5p7wP3VKSY01iaN(zPyTw&puhrPiF{T<_=*RKi14}(J0zn<~O%oQxA?Of6}foo`0NNlvk0!CZQKBjBWMF`1ESnU{HLhMxpV`h;FP}oDL_aWB!_-jybCub+k-oyGB>TkJBl8C<1zuZRun<T1-BSw?9ghose#;&rUxs8t0SIY`T+q^8l3FUD@^UGx0&Nn&CHYZmZ_glj&9Cc>G~}HoZI_Uo6DP+{|kY7Q@-m+3@c%50;BBtg2X?POnZ*7mfL7G6vU}u}xCju2Wbht|yJf<eVwTq-rVo9e9OK)!<-sHoZEA5~e3GtfTS!;j8#ewxcQr<V{Qy>X5U^`Lw?Jb;*gBJRYCDFFy}L@?tT!V<ywD&(17DHHrBfVRAbCs6Q^RjwCV5(J2RGG#D<ho-Dj-DBW(q5b?DbpUe;<$6o(J-ul7Lj>q%K$pz*gQV;Y*7YDORZ50}B=}u6Osa>2&V0{=K4?Q^mb3YpMfyN(wkC|rkF+)MI^Qk_?Wd*1$ZO?;42*VPmv#ay+m6ejHij&jnyV?w#hY)=48)bT>*?S)BwZQDFVlljkryS@V=BCVRVi?!o4WWQFE@xB3-y(jrOrz$KPMukaXsRD+Rukrc+bpB7@@WxQpaN#nMEVfD_}dY~>Gz@hB<OR$A#VwT7l`W7>7`fsuKt{b8$o~rTF_1xEVSsdI1i5|qmh@vSt)g}!hVR4D6L=;l2Qg8PW}w?WV&^N#9+DAq|nBL$CzB8712BI{n_68-Wmq_Dx;ql3o+uV^3&wvjWU|LI%6%KUR@kZ5{h1#L<JQdPehf5bu`i01=B(-wtxi1>8Hm0>hkjJdW597faB&0Q>U_JRC_64Lq0E-4bJ9o^1y)C-^|T$@IRLL?f-S_!B0wDUwMaWw0#u;TTl>g1Vwi6_gn*9*7U$T1r%VVAA$F#eEOE&XR#e97@HDJ%E?a5C~HUs48-y9yz%h$ZR1B{15znT9|B%e)yK)gBOyPO%$zKY^9E)RS`w$9rf2a1h{NIZ@A2$tc<@n!wDECrb~>J%H{Q<}&Q>v&`f7iJqb><c+6P_xzOh_N;p$0dy&rxM2z;U?;r;o6yGFJjhxo0Y?*2*dZd0kD>~u(T`whW%@t(;Rw6)uX?~Ncn@bw*?O)k9v5@CCEhDN68)i`_WLb44gT)a_GGhWc6vn!T>`2u~%u;v1)j?%3iJrV2`Va7yT0n9*_K-M)XgL01uCe{&CT~B;LidSsv*Yv`0C;h$nC~2zaI*sd0%r=EWj<r*u@N9xq4rYVQ1s~CbcB1Hi1<t%5Z9eueCU8ja`l*48+eO^PORX>ds%=gUolI#7)z?&n%h7oRx6vEtBgX!_#mC_+_7u2Fju_}9Z?NgopVv^_DT|R;J6}|={Ux@oOr{cT=N}_5kLy_)>Dv5xtf0oW6vK;oJvxNNVWoPDImXh-wY~5X|I^{$-aD|%KAIjOsAA}o*Tnf~Pf9U+UC3CdDVGQ%-fwz5UWA#et&?@*o;lc7G&iT?#>s4Y6{BQeMCL-R#`;ngey#G1HTE6dJ(g@LH$BRlQtid$q#=p%9^H0)p-qgj1~rj2g{EgHXcGA2_YKr>#=^(*a@#<x!O^tZ?s(Zs;wK@;6?J+vy&Ru4%&n_?=0c@Bn$Av!v*SfT_adIBa|>{y*VI+>5Q(YaH#yUO&mvwrvB*0!z2RcGK++vwG>%S>MUe!g5T&1DA>N5eHa}PtxX$HSY>oA&hbNdvza9OhxKKcbWC+v4{<WxmTcWC45=XPGe}$olr>`^$H-#sBG*g%SLNaRy?7GRt#q<LYJDd9rwGo?*iI(~mVzQQ;*@T_qPghiDC#tl{Be{zvH@O&(XVsT(c2v!hg0jE@iE&-rf=Ak<v7b8{qN9)A2lrZ2#S87P&c<V3o4B{5+50NKYZYFkquGUQrbUE#GD~%b>G1eSuQeQv#`E%(dbRS}vQ7}@GHN84(1p*&l@h3xv530yC%yqF0cBHWkOxxk4GGKr_$)?-&!$=#EsRrdlxEY9!&hH?PLGeKGmIO<MbJrf-R|PQ<_*RorIW1zVb20F&;wn)_l~x%*ofGL8n((YV6|tNlNv=lhV+g3Y2!3~dJugQ1{mV3F!~cr0vc3H&`Q#5c1`~C|I&oCQ!G{#J9gUPxUyJlV>Z7OeJRPo{OL(gw)$^Ji{C@iV)~)07YAXrw=<R}TMXXFmZZghanyJZMQJKx9g<5ZIN3?m)MIa9S~=2W^yg@DF|{F9a&2)|v*3`dOvzPnp>mU}ckhO0ZmT$%SWIQbP%t5eIWs_uQ4J~r2^Q8DWw_(s1{#4x8xmQC;0KC&OF^8XXaE$aBY;JMZVmWMm=lJ<zWCfcBXI?jQAkK(A@mMtCjdPpeSD>ydb*daYOx)NvH|NezoNqh1%%BkBe_yRR*a9U({asQ#Qwp%=&L`+3__tBY6f4OF;GYvJ=CIfC4J<guFQoIB#A1P*0(VmwGLg)P7Xf)=l>p^$_&D8kg<`-7IQV59eBt^Xr6v6HMr7V<DxV!qT;<}aZ8Uf*V^^=m}QEk1`3y>4@bks@nsp~!PZ)qGN$i`bI&2IJRfT$^0+RP_jmL$(r+|jKOKp#CYPdjJq*2BOXc-((76@*a~E1tGXN?=hOZz$E5XeK5D9sXFd%J(uHPS=;0+Zq5@=QgA5*j#fBNH<P-<J_!U;$mChN|}H6fSJC1mwUMf7ZS7&9~NHqf3oK8QUoksJ324Bi9S(7!s#rVUh9;xciWY?&F!-J+0y2dIPJ2p|o2Gw1nJ$r!MWt7{5UVIV{zEXKkrYXNislBUp2oeU1PoqqWb8o{4)bbFu%BvVrnXP!QREFCeGc(0Dq+ia7*N~<KNxTl(&%(!|OQeS3EXq*lvkAdmj_vzDWWo1BysyJ<&e+YQt+$Aq%6l3GRJ=3*Iap}jWTiQCT9th|yL3e@Afd<~>&{5<D`_zu=$8QP%xw<33;GVF6H_B<15d;d+&F0mm+9F8Fs=Bb$G=(s!uDHvk$p-sx>T|wf=~V3Yq6P7$k=xMKd`caYGUfdqY<&e~p%<m5h>G&i#De=x1U1zEqwvxl{bVkdQx%s%3w`ZlQ!#VB%2=R(T|=H=_2sv;P1@8Ky39ttKDzfdeSX=GuZ3z)V{8L+!e`-FlVzJq=GxPm2eqptI)43sDJh5nr}p=_d0si-Vu2&y6<?*lYg@C?=P2a=D#F7PRp1(^3Wy3fbobv!z*1kcJtZjV;rEM;B01U5Dd8FKMAy$n|3BsX!9y+C!>HMqwr?eTH&W%<a)DcuuZ(u5`X^<sB?9t3N*`_=#L!Y4ah&bOurj*(ZWR6nB0BVdPx&I;4Y+oMFsIE>%51o=oT<>>VsAODN~?_37#f9(pKf)h;nVFCo1%kQeQMa)$;vlU>CRo}(bv{xpOqI!HYF&k9J}tRmpZc);IuuLy(TZomeID}Ym6zc^@(fd1U0c!6F~S%T5kHX4WY_pSJk(CS<0zL09+#VDSgQ!UXnNpouMT%zL!tphkfKV1#5rzwt<&*K_>`AO7b5@CqfA$P$?A%cCdcPkOc~Vu)4F%A`%KmT)hf8#8FSpMe#{-EJEAm?BmdD)>5Vi*2W0G?aSccv+cHL8;g{`&EBSOoyCn1>#N<D8EtR&0nW)dQca=2EpQqSeTEleeS5&bFLXV!pbKGuD|S(!g0gD~r28Ga-bxW+4G}pR<&UMlu?<<%ir@54BvA!Dmgs~zwR#dwE(w*m%<{ZhE3J{pE(N~H2gi=fs49t#Qz0cJW#IuEZ5}Zr)R0V9^2=3xvq7HjIkl8q=Bh7dn0XT2n8_0bG$MOSR7KXfoI9Mu8Gf@T_g6B1nA1$)I~_k4;Rk=<2VW9P_YhhCnj|DcQdy9fmMUI(DfkB$>{vj-TPUOy7P7OPuFX12Dy^P!^&s+Q?{$ltH9{3DJ3ShUjZ9?4`cH|wi>JRnMN+QIN~ztGslO22!k@~NIa-sl1v>*wuHpYnC3ne}vv@%E^~$q)bRO|XzKE0RI^TcFkPuexwthIj3OgD)Yfm=fsvPISZ6rV7JRnZApQqc(O4L`~E7%Dcr?%A=*k3j}V`_<PZ&z7BC}4-Re1ck}Y85UolqPk!D<_idxum=8)}CPlUxW#DmSO~}T}P6sikkeRG2$acjB+#GZ^IB_^!F6Suq}Tf6j8zCTQvp8Z%dM_Y%s!IT4v<z^(%p#goo_9bu>EOQW>rU7L)I);I~mmem&n&kwzV<2vr+}r0&QNb8U}z-zLHs%uFjaYS7yC?(s?W=C!?Sqxg5ESnr+>dH{3~p&L{SE;hd#e{WD_cMo!`!(aN0!a7QKJ$1a9Gb8G+AWWTp?Uzra;4s+^1(LNb9k;4b=t3~}yI#RuGiCAUb!#KSvgDxT>FH}fSXB_>i`2NQCv5|BAPRX91XjW*tPP-T>)Tq2H+grh?(T}PJrpAdXz<{p+w6)-gi@Rp0p_MD$K;L~Z&{lsC$KuL%NZmb!lG6qjrw+nvmyO-{RkBa&?d$19w+1`zihiQ=s<Q4f1;UBn7+6@KGzs;=qun6UbXwQRtynY7`uKwJ(z4TN|Fj*`wFL{Q|(}hrl`-%)5XFjqn1paRavUEk)0th69iILuSQd)_jm=3rBj0O=!b4MS=QRzWs+XFcJj_{3Z51U91>tlvsWvGNLX=fg%BclZ-)pxP8)yUtPw4B4KWuIYF2Ny)EWc&+h9;H<s0$n$o5XX^rjsCJI-|ip7(D0@AVx?KDRlmCpd7*?Cy(&0HHw`2-d)Uy)o}2rG6P?IDO@^wrllkY1VhOz@9;Es89Zy;2x{SKq2;tTIJnoy333#<6!%H4OSa*eFC(^!n7^^bB$_U64XB3Rm3ZAq|*=j^;XY3`MY9$qajua^>u_tb!zSIKIdvNax~|Q7*DNN5()$a;a<Dj>Z!Jq^F^_DxFFJcJKylr`rvq-?&h+T^;n<Fc0>`Lit$F&C6e~!)9wc7`|<fuW0{0F<>pt#XTQ(cXx%w(on5T1952sGkt}x?$Ci4!xr4~_ji8j%U9a%tY{RRiHXZK@mmV|~`}8tt)hnN$zU&Yp!0PFD>lb{uc*=?gXHM0`#2Lx)`gTMwt!lkZ@#p(>{zgde-Q6%c+k7j4JJ=Jvcn7l1Zn&Qxk9J)37+7jj?p(feVx$R(*G^Fv@P*jn6E0l4gwhRD5^o4z?bMWoa{zaO>%9JLhY<b{vYYJQ^+KtW>E?|<gVI*5SXwu^O^-`7(p|3p8<9OMvsyb{SE3VTmTyyuP$iZKZ&Wn%yOrpoSZuzIq~ao&9m=t-$e?R=Of3(Hx#X}`_4w7fQRH8+(WsSw|02IC?v^C2-{L#jl&?}hi<-_sHX|vd^CvUmm2s79R|UeG?mpi1%bike@iu`ex*LPjdo3<nV!mr1lGaxG%lFt(7uT;hOaS-Q+K^Jga}h#Flv=OWjek8a14n{+xBCcHp9W{)mgWeg-BrGuR<rd(wvFmV8V?l4ysg}jW};kP@>A^;+?L;cMn*TDIboWxQzg!>zgJCkzJ;MyGui)EgLbX{r8Jlj#N8`)y*rBt(`>mD9*Ug!Yl6-JIqU8U?CAb^Vm&I!DcOF2m@0&T+JZetXWS@kTFI!p#czIt(!G{2h?Q(>roukDsx@0%%-2Zhwl-R_fx5MJ>Rri|LxH(<Y87`(c&0TWVFWLBmEKva+mM~LudfqPB#!%Sn}1$(RdSt{wWVslaeQb}m#_1$Yoc81BzclCO84EhxFuC;oxe_hX11i>s#onat^tzUMdq^MAGDYC2H(;>ZA{rlt#<7JUu;N_lbh(vZSkUrwF1KqY$ZEEyCCILJF?M4ffkh-45E3F)EcpByga>1+y;mxsI7P3Y{56xzw7mx)|sv7L^=)}bG2>v6+yf;Q`N(STdn%#9^mE@yG%{}S_qBomUMSOHJa^RWAuT~j%Z&zaQdjhA9Qxiry?KJ+dZKD@Q~sdB;2+(k5%W?^LqbcyC*zy+vY=Y_w*1<-r5{g$qCqjmb>xw;r`n;<CSi^|GG&_lW$)zpWAjH(>v6#I=&726R;|Guk{fliS{f-ZGrm;`{Ru^hPS)4T4Z&rrni3-_4$KVyQSDQTJ;KTD1Sn4VRw&qQET=P5H1*ul1}})4<eYXzU+3$TbZtHOw}%Z(455Kzk8cc=t*Z!hzmYmcdt}PEkM#93iu=y(=}do(FlP}C@LJ_Pr*qdL%1!DZh(cc%HsuLyGI@kb~uD8z=v4%`eHaCcLLis@U>WPf$hQ_n1fj;-0IHq)m_WXvRy|K=0&J=BCOw@h*~<r`xi|K6!!vWU4b-1z$$h~pym6b{)WAwBM40V7HnC-Wg%Nq*mz>|#?IbRAF#0(t;3;mlK@I>igqCr9tlt=ec2EN)h_&gQl6IH8i`W~mSc$1;j#vfu{8ijoA?{RgFs4yWE8u7A>iUe1x_m?3Q(377sa-(qy$l(EJez|X+}!)Qh<#FwzL3=AyOkv%;Q!FYLw{lLex|Mn&81J_Il`r)KatoD5hFJm2X8i!GCG1Uhh%8OQ$5`csB;Fr36bK1+}jb3)ybeF(tihc@iA<Yvp$@Ym)#gYpJP}*Im_D0hv|0bd`v`6bZz((ckjrveyxMaP2+*)>E*ZIDOig%r*0IkhKQ2ot@iR9sRtw=MP-MbiZBxRAV}h`N3Y7<)Xje?%(U!0(>UGa;xRy<=eGV!Xw|hRakgEJY=arOt4hPZYcKt!|Q1^gkL3WfEDZA?LTOp!08yOmD#d%5qyK-`y~>6XeLig>M^;vUyDDk-UlJEIxom|o3XjN%_E3>VB3by_EN=|o&)P~t~p)bKa}pOZS1NrAya`mmTe~Diru;>zyj*opy;~u4bI$$Z<zbk1zFRIqia~XKf_iku1j`_R!(m}Yq8m3jy1AxSsE!+t}gR;o8lWZ(Kyn@G=$>l5#IuC0YDNHvFv~@C`3h2Zpq95z=s?`yp7<xK@UJCJ~*lf6rjn4mc*<RFNVnOm_mYeD}>fcMKiUEe|sCow54^0+uQH!{gqo5Kfi(Ua$^7}fe7>5UvI>C;SYZ|ds-{jsAZ-4&iFcuABA^)JM58U8MQYRxDH_cM(6~X6<FN%t`g;s??U`MJBh)d_N&VB|H{(N$kAxiHm31AiSz#p?;{Yzg-y$M#X1aGa;gz7@i`!fJlpR=QHJD7`pw-_4S<cU^B|AH5-1FBzn4X_xrN$;fk>H3ub_@Hn@h?j7f;LEBGxXfD}9B>RaIDMmw|^71~7eh>rnUqm@nP_Q)t!VYS`@Wi@H@eaoiID+XnJv_u-#z-H4jka?zDgtg)@jl<wko%5_W4v*I&IXmjlyxu?=qyy}r~fAsVsyV7A%o=+ByFn<_+k5qF^IK8Ms;}phZY1Oy&JB=C^*&CxP_2ViM0DB2dta`3kS`A@4xwMHhbA)tZ^qHPmP4t1moUj<$m;hVTRV$MB27;0}+R!%yc=T<ue54N+A3V0@6^20;>-p^WV=M}QEb8mOSbJshI+Vk*ASVo9IyR#S#G2<KTsg~ai;@`|$BaT5v1hjxo8-Fh>mL?B7V9qoKvUZ$k`CQg)X$9+t%$T^Y~MUR;R9mL<B`_MK?%wt3~Fhk>xJX9_fsmR>aB4X1<+x)@6#_|(VGcOKn$&AKTq%XacvYxz5aZZ?xSjvIN@@ZfbWf=Kv=}K>ri6f<@0JodSm^A4b+=!=%&-vuG}oFjIH&}ZR5ZB=)^8mJ{X5mu5Zc6#DReve85|W!=_BoL}OpyyybO^T)l=gwccLi<0dOYv|4RnC6XUySZ1M>^{EDRQ`>yC{VaDQOf1Y>5}PxfrpnW|-$bsf^89BDdE@fiqjDpaI!miuTk*Y(lOY4uIhzBplwad40LHEFR-t@|0~cwlG%yNFEqWfV3PI}TD$Y}bgXWGr;xvZX9}$y?3D%`0P4jTMjC4p?H4f|L+f+iMva}Vrp?=zIGl6|8OQTdQc>3-ei0ofXcTe19#|7G4+@=}xf=!-pPz?!i#hN}>Zu2&>7*WY&Rm1yNcvy_@ZWJqsxbDRx6vm<O)G<R|itQ3Bo)dXT*5HFSjxLAwwdmnt8vxbUlv{(Y_V~D_8(S;+$(0%|D}%QZ>~)VY*Z=rMAYWJJ_Vr^Mdz$oFsoQHqUZ6tSJF$NB7GmqGW<gCAj?A{R0>fJRN9ewRE>g(1sgL9=VrkqyK|0@QA?n1h?XwQz+&H}p6h}YqeMB%M4pf1p{G?Q65_RF@<Hx`y61u$4*EOW5H)2RFe3czWiHG>>WNcgF*IMJ}1<(|TtS1?Kgo{aV7gawFl7sVrc$0^3{UhvUOFSlh5x^*<JqitCs!YI9O5_8W8Cs0)@VEnJl=@Plzm6%HZuM*tSIPWz3jk#!l9<^09+m}Ie!o}<ml#g;E8q!b^CL%b%p&S<WwgqrG6WKmLLKw665SHqAY$qjiUEUy%)lIb2`IR2@vLELC9jE0J(zdc-q9!<lvfuK_7(<!tmr~s{aZy<+=u21Maw{10`}uF!gM8L&29ShmC*6WI&dg3c1_j%C~8qI+ofA1pVS%|y=FK4ec$NP5_TjLlAL{ItUuwu9<IuG8&InX)$kEAKmxy{KZLFTJf~mA)?Ax8o{FDjQ(FeQTb!kV=|b$7vITE9$c`^N52L1Tp_hB&-386X3eM)V>yn+>r>|~S*@3WYkC~74q-f<g9Lf`LixkGxTf)8>_T0Z>hNZVJ#E)TchAOpJmIbuZ(s?f~xW$}$UoE>#a8RzZr~;@_5*}&bDW#%!j$uO^)838*^nh1e^~&nmI{&<%N#7~Ti~Wt}UR(8Rfl1AN+2-Km%^nouLwt;mE0ao05`~t!gm{L%^z~&PPXRu5!+RJoKH{yJxjJ>IeVp=f2<=JYeEf{b%|f~<`9w(sk{XvbcL6yj@NqVyz2IGoU!n3QY5d$20Qg{_;gQ&)gdDb!cXv{BIL{R2wZB_q`vlfA`}?*6-_=H<eI9_dEc0>iWm*=NNNNbCcxzetA7a_K0j0%ty%<x)=XGF}5z%GPlDO2Z+zDUj5mFWnV*$r`9jA}P|3xpf<J{p%&k=eUpXCw#<t9RSq>paFu2#K4t)2uePuxyC>-Q2vI_>%U2>g+ym}pn>Rw#J6^KC`1tut03#fsqwJk+{yS9()P==tqvll|)iRSXdg%@D(418Pq-l$}4t4~TfPv5wdurUJO0`d$8NXZk7uE>V2UCVvTpXLhY*hfq+2JAY-%*Denk9yo}<0fre!nr@f^?{Q4gAsD|I_EW;m8!q<7V_@!Lx4ZkrAnI$g5lju0#t%bwPf~4j`|?FzXGmSNKarTZ&*d}5J9r0B29b=_uCgh0WUJ~4DQydE)z_HZ+^tYD*PGil=FDXv$HM=j8L`>?QxtMD!B`omH>piHZ5drQ=qE3NA!=y^c%A^h>$orE!o$y5^!9aa?*IKzVNdg+LEP6%J_w?r(zhUr?`iC5ClfWLLc@09>n@FlfaztuK|n_hSC3jCg#`8{DC&Q1vt1<mqWMPo%6iK0cC#Z$Ch{^AXB!J83fE5AU?iPvhhEkdszbA^n-$OKYTmqiZn>~#(N?IMG;L8@00F@ahZ3h<wX1Bz^*uMlnoiMh3ug{*s?fld+(7!ap5jEzvQd<m6$S?4#~`1=@_>i2Y0|8o@E}qGnSodkk1UBIJu!<xWXB;({Q8fMYD*oG&6&_jUhY^;gbze$l|sp**!x^ljd+G@SGN(g04~MUfoVR&@>7M8w6rCs^Z$uOLPLaD-}H8)g;Ob6tm!z>1_IV6qvTL2oIn(zrW436N@pQD=i(S6B`jYlJQu$$souWQU7i}XXgk{n3c95{g5y4}->n1OS7QNdByW=mx>qOn4-u2CV6-=)vGc%x9x0F<G=d`Y>6!d)1UPhrOt5)=)`oYbcuRenm(7!nfst6bQhFyodK88lz%N5hloqN%O#`cJC@9O7q!QZdS|JsQmezY|vbZVXNsJRIZxM5yY7VL>X?iv-%jP2hO9i}<#3|zc_BCE^3iPKdjYcD_uDp7{ie<|<d%Q1xg}N*-GUvp+eE%gZb0WSHH7Hpa+*+VtzuFVTol!KTAiR;zD2JLjSfU3D;ZrjH6wYy@Ef-1=W1=J3!Q=gSZIS{^tzXuZQjMHHgZN8XJ=D5)Uwjwt)ic(PRif4Ne(mIuh;h`t*7gD)D!5)B&$^4#1bDu7Rj_ZZLy5?YE3z!>6-4(dTvh2%ZV+(QFl(3RTg}L^H21{tJO&;?uROyumF8b>%B8p`jnd`va>`k_Y^}<YDvYt&E(;#QPE=dfCJ&4};b^flP@l*EAZv2~K(aMxc50<RN3%uniyw3oq4tNqJNs$zRkqVO!I&7aJ^%UN{B-kBreWf=Xu1Ka0blmZKFnk4ZvbT64e>Avk&tGb84RT?{^j$?G_4ljB6~t{D8!4`FAdzhS|~EH6hvLgwtA?d^bKOmoX@24u{~A7M=1*ya?^sHl>cft$Ka*a$07^g-frb3M6kS<&<uZG-Ul9QyLfK$7FWB1G8;D4ioSI85jmSZ#pQ2XZ2cTRfpMq#pw{l)=HAmD+@!o#jASZGlf^2lUw0e8zr$x#CajLtWrLt)d06(Y(r!ZIG=Nqa$t-ya!gjlCQ!>V6GQGou?a$ZsYTx%hXrOH~pB=O#!Pa7p0ZkC!4a~(N5@kc%%c0-v0_p`A0b3bJynCWnCNf+Mj|8PbhpTiQlu~8+!q|sjOMrd3IPXR7hYJwcp}bl4{7T#)*76jYr4mCc3Q_Q|?5Yw%v7MF;zV8RjCyoZh#{5f!eGd?)0O}I@lRTk9$5zW29GP7ziEYvY_d>3IZmG9>;=vYiy^iuxfTETt>8dYVF=W$SZ6a1O+O7mqK<GaSZz3Vbmk9L_snG@NKkU}>{fR6>d~Fg}LL~lW;-%jiEsv<V%BCIgUd^a@coiWIm#W5X;ooWhTHmtas)g&0#e-}M!Xp#U&uF#Y+t_8PDL;BjpzCy&RjWT5RdamI8jZ0<X<7khq}{zv16V0VkAx1{_-s0F`jq**v(~eRZFZGkOGOz>T~qc4J=Z+!!9$~kz`*HaTGpPvgljPqZK<Zti_{_(5KtU_sxzV?Go^k$2^(|2<1hm;b3j?X_2#2?GsdSqb(I!+6zglNR&uL6vT&8)*XwD2LIz1WSC?`?>Gy00mj8%~<gcf-qF5avclQ!#R=FD7zI@+o2xTTsO55(Id)r{Dj53GmD&DYik#wc=KcR*m{FxS?cU_0c0+6ni>d+1zr1ztO+{LHuX-`^JY(1gVK$DX4R@NP?YY<QJs6=!Y-w_|Wq|VdhE!|Cas@BS<?@H$oS(qN_CEfYIN&=X^e1tDnD7FCi0$Zc71guwJV2M~Nm97dvC#sM9(7p@o2dm-=Wu$zN)-OTK_DDOYmmfql?FoZKD%yYk5APoap<NbF)9FG0{NQ!MSRwBd{xHeM-$sf8BeU?g(eI-QEUB>=PL#odyiz3O==X_-CpO8^@3BuO(q{DgE>D|>LRn6K8yy^t1E-s{adZ%v8$u!Q$t=hd+Hvx>GFSsNGCFwwbT6$I<|E~7j1JC+pRB=(01!L`l^7dXW22?Z=}{XBlp7y=ROR~B=ch<bE3h?=-r~xd23i%cu+Rp)9lyPBMkKDT(c3ZKaJ53{jNYES{qVL-D<u|~05!^{KwVAW3>-|ssk8gxQ|8av+xgqZdVRhLN)bFm>;y+|7jKn=zbL_80x+2iC3`*vQ3(MuLg`*~Um;wM)^DTM<<u$*d+#3Jtx@|d0AGkS;7j$LHWaaJ=IawK$!K`Ah1v!}PUmL=7^vYLB?@4Oa%G2qoXmL8c?sCnE^98y7Y(o%Qq!Yomn<$I6XkLP;Wdt|a>S_{RjJ~j6zbli)A9Ds0kee`Lh<5iUVoy#BArJ--;}pR>~baup+<?KBkhSmnx(Bo)REE-KuVQUzRkyH2TG-(CIAA|HOG+*qt_Z=1lGEqV65EVa|3{GCq?c@p6t&d9L9i!=~?~wMVwxpjX(K2bbL-ezrQd(DxHFAc0L3!z<wNJ|5_^CL)Xc~M>QG(9`ec0m*|<!!FsbX;2$p{2L|5~Fuu~GBIL8D4}3nB9g!_5tf)Sn{tR{iT}9h<p91Yjk8plz>>`6REhg{El>TJts>v@dLOQ*A<UCN~_@=&HiS$As@v(5!0^~>C08q{^(9<9t(nDVyPmam;_m4kmbb-GxRxmHz^RB)Ihzax&MWl2!U4_CD#==Y|Wzsjw2J%BVi^LNFM?xk%F<1lGu_1(q+mQFh;DBC67$lkSC|*R&pn(tq2a*Hqk1!iUO1=`!cm|mj8{r<9oxuMp*r+|g0=CozSAuTim<|Tgd@xr4U7B?Bc$CIFGO8=IJah?{US7?kFEn2+ga_eK*wJsMHRZL?x45*xQaX3vWAjpY9SU`0f2-4p0V1yE+^0lzNHv--nQ|B%|HmUMWlm5w8y@pSfbCoy2eP3Hj{yk-&4d|p98+(gboxX`SHB+zR9+sZ%5gV5kuKZQ7nzMqh@`FufyBWnI2K+L_E7us7;3Y##^2*0TSdU+F5$I@ABKPbJ&89UwyX`$<$hHKZ#X}wWr-3P=jXZ@pG?LF=L}n3kzw_LcQFo2Uwc=zxSWQZ!pyF5GMj-Wu_tn1#q7HRUXvX{h8QqZdffniVsd%Pug>Pi&Sa-G3fh)IQ(ZonB>Lq9%d84F-3FAX656C!bXP8#%DgN@Ktcg!U#Bc4St<4O3hFpuI9`R`bS*JJAvg=9p;dXdmvBqWNl}&?#f3+Tt0Adp0V@KOR8cRg!PRMGCQ&(^?e72Y60m*g2l!qnsS%c;o?dcMK{l`#ZVmK-!EgfdO`uE~dMMYa+m)t!b>8*)u$;Gg|L2B*HKd{uyf8W%1?CH%=jg0)5Qr&^j-&JaMDu2$PwliM89qm7CZ2ahB#G#a;SSVS<#O9v`jbLGD!G4=aifL9Ks2_n`fw^_zNu$nOIR2PsnLg57~`nAgV)6Xk&brZsg1%wkf}7M<LMPEpkQ8bKyt@pVF{MtS8x3%K`jUz61PXk^MlAs=6#MoOagvu>A$Nt4{HP(=IHqPVvMZ>R1JE4T=UlfoZC~0(XYCqbtg_0C|Vw7eBgwjmv8_9rau~wyn@H9R#2IXwiG>O=YZ%(Ijb%^CITRJ`D13-!PVut=vicqrDW>W$h8xci+zZRrPA!F7zPnxSAUmxZ6>byFf18E35XTY`)GVN3}B9xTC?1G3Fm9O4nVn3p$dhzk%kHkaGTs`5yobOL&~$Or#_qftvN`1t1=}yKNFm;#9B;w6m$xwi=BIpWdqZ_OF!-V2h$`<bz>|F0P=Bu9)5~}{;U}$963VQt<)c=paHfhwR9}#z6Q7@jZ;v9Bx{Uea#6zDXwYdb20`%rSGc2^L#j6@U0r`jt#DB_iv_ryW!0%c`P`)FZOiH(NEUU%g{rC&b*Bb=HP9BitiIgB2F}mN0pmI-FFW>o)nFnU0vSC1Ftkfi++Wdd`VM{1%06cD@-e4B0R+9f`jgcK+c7DE-Dq@m{wr-l`U<sIvui(%u)zxv5tW6~F*MrF13*<@{9^qn(yH~{rj>?T4rNx0EfCsYS3=-}RpHPTC;NTQP$mMpt*}8tU)<rdfZP(#b*^+I7MBYHgMpN$Cz|iF3Q5<|$Bs&O{~{)cSKu)nbp4hM4<OgX{i|RmXvOK`kBB&X`$ywFHtm1K@}L*_;2@z+OIN)PxI7lG-$o}DBMCv;+U8LZ=q{7{q7rL~y7*+G*giDLRUh<igyre*6o5$rPxG$NjBt2b*V8*zE>5j3Mx_Th+8m0TtXaA)_`oC}gCpmSIt&_R(e?BrksXNsvd!sKgAx5rIyD6s<FkOey!fxP0IFG4<r;q@3j~ZMDq}6eb3L|{Kz#$duG!W4e~M-?o;PMv6sn0Ju1wX;$G_5W34o2d+63q;&WqBk4?vfpgiNnK3CF&v`F#qgEofKuUTF#Jd1M&ZE5zZYp~N&{Sr)+(VxSHb;*Q&BC5ygW9$z)yFKQ5c$cNAf0mJF9Rtnd}8&fsCoPL-dPwNoY=(EJQY#X3Bvo1_dKxstZz)cX3>bg%?Cs#v(1mfb;{)pmpBfw72j(3k}#M6~)|3(pSoPfiv-9mLyt<+8b8kFaKc`srVRj9WrtiQ&%tdhEU3Xm<~WX^~?DsnLw;%w9t#$ItL9r+X$s&VXDC+tRmQNWH!wV`s&31E_3nJ21x-uYjDp9+_0;Qgc9oq{L!?&>Tc__k-(t`%e80Xn(#awOyB%BL3CVB*Kgcqj-#(e4rT&eD#iM~J`@qblfO873M4gMqSF<Ll}1a4SJ4@5ixGEi`(j@2-F{16uR_)tt0;{AC?UM2-5t)cx=HEE8d<_pksjwIfkl1>XpZhJY|TLfcZ32XGL;Hs&2TX5<pe(t=^MBISbI4GiIe$p`$A$mR?^W~psWd(gum+b8)7g83XcNj!;It}=-&Qd7vepl|U@k&l93n|x=uR{^s}?NqEdF=2X4VRW5-95zBj!ZF>{c${f1FgliSNveVX{*=vjTQaYUPBv{C23+#sl!?0qCq#81bC>TnjuE)>1(=~{yC##^)}%5?Q3a&cK9u`X$Q;y6Ln+rcyw;;n1=750h-H#|A63rEt)wL9Y4M)Kcv-+Xnbi0mA@X5FO$@Ut^f&!Iw=bzAVS1xX7AZiJql?NuxaCKZcSOEDcG|$H5*0#NKKBOGac;>sl)}d+Apej|dQ7Z%9>`&YMiW9HIpooNNObG54@Es<E7}vA2Yyl<4A`=iE&*4O;@DP@v_m4#wXq&xmyx@z1SdhWQSn&47)Bam>M1xYV}9^D>om~W(aiLK7yPfCOu$16W;BQZGS^M_0fGzlkhV^-E~_tC2}afp6~{H2%xq;T?F8&RTUrbz^Kf;h-Yn}Gu>~m{m7GH`@T3tValja?%h;}<1t|}6Vpr?E(gLyn{LjMhdFUIw9Ux(iiwQ~e3oW$55Gl)mdPKki{)k@7i|grBPF$gOB;uIHtH2Jaibo;bqb<#nY<jlMOK<buAEOiZ;dbUvkZ)xk;aShv8V7n@S4jIlFO`5p?UHoPmyvD+fPUz)_)%7>VfQ(Fe=TfB{7V!Z2>_+IeKNM=QZIBis;I#`l2xK;@Q!zXxsq-0Y+S99tam>DFtsuViML?q$bkbhTbGpiXB_y!MB{RPA%*Eui*GEvGBp5gJKvvZt5h1T5W1^jphfs(cp1t%Nhm_C#>OIm!F)heLzB=C!W`%q=ME<rd-%uSj5dH6I!f19k0NbTgcq_d#etQsVA3LThs3m1O5QuEbI_KMW?zUQ7q)366r=>=bV*Z`x?YduG`KY-3(*f)3xH=xQNQ6b!&sXW`3d?8mmyIF0olPnMUq^m%$U9?xBFR3R-a-(0F)w_kb#gwH&;-8kQdQcEGd)BYMNi(mK|2~Olz!4Sd}CY!De=o4`F0&Y0riJyj`xOc(Rds-?(J6a~0Z=BF9GH5771hb!Jh=L{GHxpJ`d1g!K;dexUuMzTw1{5tzuFu#;%op6~HcvV~)?o)7=WCS{_6Zo#t(Gq^S}vZQbKKbX=}8IjIMmeLBy5xG4D$FX`dfGrCAupM1@;sv2Y^tI&fIg*;~syrnxJ5TGOzbm!V0A81!{Crv(%y8i8j-WF#aE5|1OSCIIkA*^d_4$0yg3}aYt_s7&oW}grN1^m@@~&hwU)O}QlVftJl@|ukDzvg+jAjRu#UG$(ke|MJYFuKtx5^MU7VZ$Uwl8Q={{AGV34pVtC=%^4x_DOt=Az=9T~+#H%bTnVCQp6yxRkuS2<ua#X?rnuga`R8g|;sj^BwG&IIl((yp8N9(-Pc&$gcNvyr^Wi%w|)pHL;OSt%&nHZ^UdbDF>J_QH1DCnf|_hqd%pVP0O7(NYb1fgOgF$Is;}IXG2qao~eLey`j+sk1IfL))_t5JLyma8Q}%z>_i*BeI>Y66_<+lq4mNk3q;xW_4c-_U!bZ@0OP%Y@8fdF?u<yJ%xW5c&)67Wp864papekO`5}N=CyqQyy~ji4I1$JUKFr7!kx><F?otxB6~WFq*6RQ+R41LIy6v_vu^WgBkJ(x1gWd$LFwSE#qrtRP)fs!H3f`Hh{XrBihJTcB{@5OJmqC&;@~!3H;an~P27}-|Ieiz<%UG%XUhmGXJk>J|r)j9?EStk{OZXR94UTIGL4Ab@r>?;0${K@x4y(%lHAa`hW(q?=INO9+sz!Xy(k;^T^PICmLow;J65sKB!LW+}TH)WclDM?@c&KQ@@D4yjAkLQQyLVD)Wm(f6r2b)RECb<PC|=cLF96&(zJGa>niZe|+TM0C60+|`Ta;pQGTde7U>1~NQC$xgsH?}}C-O6~eAUcdq6^Sy9mY3F+U40|XD&$(cV*j$Ol>q$@!2Z?T4Lf9DMCKCvl*q$0Ax!z1U4nio$!E>5~Ki#rE)nFA#W2<0_q<=2$n7K$7FPb<uT2=J>kvaC+3h3$P`bZd`w7MWsQWsO(;m1955UfE#fGa#>pd|0L}w^9cYM9cj28FbRm&z3(3sSI}g)mjK0g#$nF79c=TV|HPjbail^}bswoQ4-jXl&*r**IABUeVu6`xWD~4Be&lU4xT-p%H+KcYJvX?H1<ICR(+&N5pMcD>b4;S7%G|qsb?j6>u*v>O}0R+}x^U$6Sx4$h(cg&vD`K>08n%gJS+WY&y_^GrfKWyIJwWFI5@8gnXDcx1Pws7|PySfw2xoTLTQq-<j?drAaWyP+1axAmnDEt$h+I^T>!oF@Rhhk7GzAW$Hca;rvSGVuLkXpK{6T{J1*fHu{ppNDJuqh7T(Q4PMB1Lk)CA(KU59z;qp=uU7j;JdA6b8w1q%2|@DmA$*kaH*eDdkg_WB`Q#_9>VT13Y}-YUn3+RAQZ2BhF=3h-Dz!@ZmjiZRm68mz#xJTWGgvijcDGw5}~Dv6|t=6wZ37+Us;0UF*fvPR`iJ_$}CD>_K5PWjFRMKgDNHi1XqUo7ANT*uG6s2G_i*4l`!9ve&!s($o610|>m=EnJTC?&o#$Fnaa^NxAE&f#|}baJIiPi%Co~gVm#SNa{mf$jE*!Hsqe?iPlMy=mwUyC_fdjx)(Ff7t>4Bi&S*YoS)3DaL!-5h1A?BM!ItO(2gQbLpUFXtaXV)GxC_2E>KUE27q~m`yLucr~J|D;ho0tykIONM+8b4oq-e7yUKWeT`DH}0&@hEL>1zHwNYF7q34&jScN)gUu^1rw@<CF<PM^uyH=bo7Fzd$GNly-<6x6%FXQZ7kqCBxSCY1)h)|tQL_x&NRSremfugIcb3aPz-Y9>P$VRUDomGY9`lJxN&bEx<JiVGlUkL?ZTd}X3F1uC58T>@!iw_e<SOuYvJ7iE*mlLvEcDstUgj+HisgP}rmAje=AP-%Fs!w%QkoCz|-Y(g>qaCIfHVp2`+N-nD8_BQSkGK-wI`SG^9!ySAG`E>IlW%AWNyo6#g8o<>3um<{H_3E*_J02UI?UkeQur%|r5e$cKVSWRxl=H<GbibKYF>t;vQW^7q;1Sx>u-9n%S$l@Via2pU(;EH+t@Q%{**1<msVOm$gB)&No~BgKmI482+#M@nr)#t8}C_Ot!Gk(;CuH@`g&n?l)#-y+&=T|$1>({A0?-8dLaYuF9PJ3t!-`Hr>?gse;4Kp`5vblJwu!4+T~+TOPf+H0%YmXBdUUA1j_8+s@R-ytw&^gRK<r$Z1!Xn<LoMecjUvHD&pZ+cKV(xS;t=W9lB7@HB;=~gSOXFd(M%s_K;8GOUDi6jGQ{g2u(_Vj)zwbI-vB~xHcp|4jerk1GF5|{sdPSv8wK7S#s#!bVXQZ_C&9B_YXq{3oW$`o_=%?&i+dfyr9?n7<VrG6+S7ZaAl?DdK&bIF@SVd4PS<JVr9sn#9t!wPWQy_a2AugWiR3-S_<1K`9{VUL*B{@G60#>Tw-g8n6YNtS<0i!2}y#zT;{94VhcjyU*%?A?$6oq`j-n+ZeKr>UDkT-Vz=^V7SdbxzN&6d)$9x9ds}6FW%uEhVz;DnKKe-lNjaec>XgctF&W21Zo8uToP>+8cqLume|~)t83Y5Nt3#gG790|0vqFJVvvG{iroAY$ck{3z=(Q*F%l#dW66{^Rm;`63G&9YRbJ;<qCi(oreRn9L9lhAR)LRY@s{+xilr-w<h8cioL(#@qr53-R;x1=b2XHY8V@531E77cuX4k|7#coOuNSDc{JEj9!@vln9Yu7<Zvm%C3SE}EvQ0|s;<OD-r@&jrp&ub1Ae}H%|xoGA)3lFY_p1jxdGS^!`#YGiUTPQ}NHIFEafg0_0Vux|1@qsQCz>nbfDa1%FtZl+zB+Tn^PPUL<zn=<cm)<Cr(%CWS?iS9br{R1Ob5&a6{LhN5-6Bsv2%#)Rb<Vo_l-|mc1fx))UF`f^j<coWM)}C^SpFW@fv~;Q9tvF{c=^;>v&P@2S9X)_0-=aQOQj3NzAMoRj;E}QJuo*3=My{YTdrFOR;)t;&ImfC3dJI0&j?u2XfaZlc*!jfav{nSPuff6bHV@8AT}pAW+%4ewu)xMy|~4Ww1vf_PR@sY7QwKXiOM69H)T;tpMeGvZAf?n08D>YkJA%!v#vyR*6rFE{a?O{BZTnW^21wJ4)_)PiTcWyLnZ5zCYS5gu8ut9I@)Dk9eFdDSkb@2ZgDX`z@aypmm0Ku&{yYIXO0am13Rltm0Y-2#4*hd@IIfHw4Jh@!0DIvG2ZftK0p}*x2nGH$K$%j2RHLl6X0Wz50N}E`gB=aUz3ie{U^f1lteGg!9OuFW)GVZO`ZXJeWZ8O{!{ceT6`&)m9~RKKte9Cy{eRFat^5M!bZGCxesjF5^;Tmoh#VtM%PH{<8c{$R``6p@A_y*DSG&8!PxhrdCeTTx|mIrz}8mS)Afm$aIL923vxW|`SeKmr|0vZL<BROF1-Hhzk<ch5f#_7VK9!V=5Koq9P!we`{eJp2<|@`Ki)pP{rc8%_jZS+<jzUa%@ms|j0hs|AI(uqo@6f5stZ4Ct<?iru~ha>`F`6mti?_rN;QE$L~N&cBVAIib!?K0vfw`EiZibgL8=@Yu351mskfS~Xjq{lN^mDpRHm#S3QmNA%`Z~uS)BCb<W7Ln93f>{oWBD>C&)$1g6*5J-(5!0-Dj}jfn$^56ld+SV&ix)gN~-V5|Sd%%T3nxoYn!JV_DwG{=xYF<rNBSR|`&hd!W>SS7;LP<lqeZdEsAzNkwmQ>i{xso-*m>P_FRPZ5-Ghzl0P7>Xr13Ea*06YlTh+z#t(mDSeI8qLwV(mxe|1c}C_ip(Plwiulc%2t%dg4Zo1cvkJ)yE@Y=(H#YFb-D~&?Si|=&vAA*Hk+X%9(-lsN!g7h4fT~Zn7UNeqjq)LNJ3WGVd$PDOb(Nk)%owZ`IbQZm8A|wIvZ6B(oekz$Edhk$wbfyyHmwG6gS~DM<0YlHMB?Fhc~m^$EhxkHbq+$oi2LPkwVl}}MmUIj<?^f9S!BEQefo8i2aJ#=(Jj|4sZGp9<1z*Ffnc_h3n9IICdGkK1=C4qwM+!bQQ~S;WFiq+QABY?w3^9y3XhP0Wa_Wf?sSD(hpn<NE@9DAbpey(;uJCrWO&3(NtSa{a*ZoQ8tN`juezEdFr~6((pa|b%7m4)<YgL2%h^_rpV1r4vw|c|J&~%aeb9{oEMo+63qW!uST^A7y5t<?Fg7vLSl?0-CGsLAG#)4mBvM=EhIW!0sGS&#tSg1<7gyiKjb`r2szpW2BDmv6MRK8(7YgFpwFrnqIgS-Ut6(ohVPKiSN43N=Igqs6HlMF=g}~D=7Do)G`uie1o_28rv0WQfx7!Hh0yu|u?ye0QBZ5u)OJAbc{0g?AAO)`}@IE8g2^K1JeR8}9(wWGp7uPkMJ|&+>O9JJK5?Sqr?xp@zk3po<)bf(v2`1O6I4j+mbkw!cz5x%p*aWLn-y%!s(*Nz>HI3FIU4_DXQv%&FcUU*z3ep|!#MhMWfAB*u@j+>2aqqD~idN**b#k8y$Sy)eG)?aAL|Ze^c3WfrZu2=6JoZ14UXJNMl_Dey1$B1@ln+FRmUVX*ZgEytatcuN_342aE1`)Fx=ED0Xvlmw>?P0-e#{*NR^e{?>aZgD#nP`uiMZI2og@9a7MQ2EV11tgY9)oB>-$Bd6ez~)3VBT6mZ~t6#a_0u*W9oA+!7+h^7WP4=py0RY$H-~rnTI0X3cWf0~7V=??C#{qf_yPBddO)vk{<&9tfmAmrvgEdU>Dkr2U~7&{VYElpf5LJclk=0GWk8lXlu=!Plo-P@eeo1W^!FrN_Q6@LMy#9*Hj^w7csf<F36L$1BV$Z9f^1i+l)WM3K*&x@7ef(0N1!%PLQaN2&mIbyB8ylf8axEDVxx<9A!`Y1xiBf8IvV?7DsnjV{sI^s9V++%4ZNaUQx0f?uZT%oU&2VClM^!1uR}53H3e>UR;1S{D8-09D>_&{6DCN*I294uD{lcY9HOm);mt{6WB7htXYkfam}zCv;rD`+d2xvH>8-CC8r2mfqvqRgKZp?dC@bFxOUqWm*1CNRz+s&_M>vRkxW|)uR$azA4)jMc{pjsMaS+W#xhmWgHuKv8{b!`j7@4D*`yjpNsNQSRy>6PIKQbl!W>TS%!+6-Bxnj0TJilb2aQH!Wa@*gRmM1RFGkViZ50h1c)JsZc2bZJ7o$f@$qK>T5E4hU-IiZU@N=1fA)BC&*D?=`7%G#qk*KDrJeFDk`(djWoBk0506Z6CNbIJGBBjt?z&;901C`u$4&&s<11`Qb~GK=F)x0laJDRVAC;{e=sW7v$Kvy5kJC<q)l!e_{PdNM5<j^Aig-`&1J<ZhFA`q)m+W?nct<D!ylNU%k2mIQtEcfZ{kn>xh`QP4`RU;`1VySn8ui8VIu>g=q6D_sm}-m^PH4alrsw+hwsEyuy=|Nb&+-fF7Ei)=-3U#oFT)#%9e3&Hn{rupuDpMz*E9#n9xSTZnN;aj0vs0g`nL*QB!l0y?~J7M+b!k;vc(EL*~^yAD^hPo(Kjm2O0o!Y%yPYuP@D*2Z7FuJknX+(xgsgQkgtzYsJDcS^s9Y?1UkzNN?>E2vqs+Jf&c5`GM&Gx1+ZAtWQ%}lwr^eh_OfK)YHQz!l5zK|Req_tCH?(T*nImaf6hEzR@M8OY*X^SxDCe7LUICCwtAOXpq&NdtE0)<n9@~L5T~L|1o)Z6b(72Sg?g)~DGaW$1u%aB21ZNckBVEg>#i2jAk#F~u}=I_yB=|4Bw96f9>6Fz-}}@ZmUiQTHUi7Yx>3hKduKiq-$7a`g}d#ZX!%B3g#`@N?DYJjhjoR<=nFntbw$#v=Z$n#hd>n?t&8t}#<*B&ujjf{{LGIL_Rp*ldrnk*b+_)NaJ3|XwIuLnK^yaG_=v?x4K^h-PS0oe>Df9U>bjB=F8Rk2J<rQi_9o;7BLL^c`t!?1*jA$csw&S}Gp(qI3%M%Xk{;AID`|Aay)gFf>$%H~>8ezEgCexN&iZTdSXW>n7R)p|RkvaJVtpxo{9qD48lsFa)}kL>M|!_!UV3O=iBa+O1`@nL9MHwT3dTTq?aC3OpMygI{oZP9alaHaZUk)+!BQ3$*?p?5Vn=!OBa0X?Kys-L0_KWdYzuvynA@HUQ4Ie1nT5cQq29eOVT;&f>f@n0l`N@=hX>0}u_uXn_@pYo+nam?g@$3u2x+ODzv3}^UF4M`x~bR$_mYfK@aavOdClG$W5NGjDn#xE)Fc3U^Vb73ZqO-P{3s!OoaJ$YdWU^NS9=0t<7KDYAagr1d;+qTDGmzor%?R%mmeD%X;TRDnypVNOm-D~6})9dlUEI`5;j|2yI#xf?m)%fk@m{e-S7Gxp}`PiSg$RzgD3##{!S!Y5Pp0d0}~sW{#qDRE9$qt+=g-baPtKC<mN$~E_#mI*Ccw7?R|gOZVnCL^5(O^lh5CkCec<@e@_i|lZi~u1wRx#c$&g%SnR}gPHIKkuQd=a$sHXFfljFi0-)T_SG6Wrf=0vwBzWjr@ih>h4}tF##KE{SdU0u4CO>KcM?Gt{WEH;AremKob+vS3(IAMdU?7tl(9@p_fvA5$aU(p`J%4{&*R)EO+QboK*|vTrsFHny3_v$l^KW3-EZ4m{@FS*HD@ZHz!I$kU`vNXSkAoI(_NRTG->zomO@OLzHz}s+!%&k&l|YDz$t*IhhAJqbc{>V5*ZGh5aa}wUJ+;zifa=FoRGkMwfrjhQUs=n*FBVl)^r(F-i6<47bc5UEYZwBSgKQZkm5d<KJk=VC#V<qHotKgUY&}1mFzEQW|0=akVWUUs6_gY^y6+lzJ~3lOv^jnfN87t}cn9_(Cc(ifYj0~7$AMOc4WuoLN9vd+RYJMlI(!d7-#WefY0-jZpx8D81kvOVA4>{BSsj!1wp#eCWdIDbj4-v`FW)`EKLOnng1c{DdRcx_6xTs^kfhr}$N~L|XtE3_K<Y>9`{fhXNWd}r@sZq4U^=CpkHEKqRL@$?w{(Fn!wrEr8Ek9lp!=t_1jOy$>%LLgcYj%H_vD%OYV;+$S5j(LIkm||7NH?~qYHtu314v6PV3d?HCQH#WT3C?dha}4e|_2^WNqPLyr}nfy>l)kc2TAm&0_anmp3okGcAG@iv*-yAOFRR0+m^9@|k;uEdEt3ydWhv;4XBj1!lFlRSRv&maS%ccl$719{`Cf;#}Xa4eCMG-?e}a{!R$8-H@|U`srj1Nsc^go!xi(w0@D~t#vY~M@6w4nAdB~g*uHEGgF4<M5sf%r@G#t#=hQ;u$cCDkL6HZ_0f7ik$$k;brl^UeP|E2O(5oZZ#OdTfPh`Cm4oMWmYV`I*DFw_W!sYIzO)I*IVOCaAo5tr8?9X@6Z$6=5fctMJgwBfNcXXNu(jw(rL~LKi_4OKLQE-{Z9O*PnX;TDYt}ah??YqF1i2$x+nNb>Yr~%q=<--@8+ui{<J7`t3q;YBMI~wgee^RzxQ4f>1^PI~0SJyH&{DSgX-X0qo+VNq2vY5L$&^6Eq{63E+#a^2l(1Hkuz`gHMv_DUflZK8(=G3?Pl8jYL-i8gt)65oE%ED%K%|poRTaV(CAFS>n<PCf3r_?A`IDVU1V!y_3qTtWKFUtN#Z7`A_U=c}nRp3{cIy%ju9<Z^Wub%!GmlN^gNNquLj^H_nG82Wzic=8cu^TgVl_~q=^TYRh4zw*#Vd--yj=XBa4aQlSr;L8YppssCP;U|@(%Sa9=$dc5KEAQ59w4qLb&LO>LqzECB<*aa0Mt}ML7RTIaK@CMod@yJ(;#bH{uestE%3}BcKE*m8G84L%snzr)~{^0MHHOyQ3xK@}oez#2`XFMN%lChp(Tf7#*OFVPPX&Nu(-h<;47uzDBxF6WR=N5>_po$pxU_2-Z~WQ*18<{mP$2C3ialddiegJWzb}Qbbi8NaKMPN?AW0TuI;o804F58|-B{&@Fw%^@1A9K!q@<1w$R6x}r5#o~9_O@`O-GG)D5C?B2;h`d}?%5)Jx2c*<Ebni|uDZxcSvdW9o_*M(XgTh%ht5C*RmV<b4FLabYAj|^}f5P8bB6bTl|Vq&oBK!U}{?*LRMh`U}PCkmd1La9mw@Gg}+2GBa`M5O3J`_+@1CR=6M3ZoI<k7mum{->Et9Th-27%^X+0%fX&%ZjPj735&j?25_@M{7sMFEDVSY{LtO(KiLT6i^}4Y2)02B9rN<tSOEe0N`i_JrTiBoXK$20qm>Qg_{e9SEdw7OdE>RTj3Tc3Z^&xk25UEd#?u11iVc~0+0wzIX6i92Ai_OJpoEZ^(;DgSysuQn!A_jEeP{fRvkerMYEcBm!S8)UOL0@iX{qh(kt7|=YNXXb+x@_bv0zqQV!vIA==35Y0okxz@5Chr{haZqy?9GzgNw6G4}G?pp4wNYZ0xVm-pC$X+)Q70^ZeM@N47J@$#LPFZuQ0t1StMvnn}HN_=}Fx}pJ|eKspi>&F13<843`;EW^*xlqCY#G=BK#z&1=6M`&+K(_-?VF4mA>I}Bml`;+b@$=75;^JGi6UQp3gu9VIn#3Y;UoJr2MwqO*wkpfAE}PuVn#~o8$}29#a`%F88h~)e#2ysn^7WBfLVLvK$1L_`U!XI=nwzz}=B{6!EZG$Sc>^b+o-ac`6#SQD)L&N9(=Tl0>Ud}*MYOHER!u}{{m#tM5Dm&|w5|DbLSFtZHmD*rb7DrP*6s{TV9xG~oW6FgScgBQfni{m4@MO?o4NwQHFwH_mwpenEkWANL!E)Qx<AsenIG2Lojh%B_G!D7Z`xjZ>Q{|mhGtt}dhhz^!)e{LzEQP1Cs6{hq2C>e0aQz_u$Emd2$@d`gUmYhC&lPu!s6XFTU!(KHC&~wT02b+84Q~u?d#PluGjdhKCko{kb&6Z5W}Lb1mnAan-ND${TY>Ahn-<h={yvzpL^L`iMxG-L_F{M=J#(Ie=l3mN93SpJO*<DvFaohseE2H!VQhU`!vqhF+XKJiGo`bc;M7hyp;@)@?n}?&F3!<>=PbdQT(80>Ed+PNo5N0_R^0cn!SVT_0F16^Ux6j)he58c5W2H3|9WoPZ@~3^U(nuojF#jp>vzM{a#sB=aQ{ajxN0uf4VzZ^WrdlC?n-Y@ZRs#jllF@7dJJ(LU6q#Wt$7UUi-k?onBl{#Ju&-Q-2}RKpWh^?Y^fqu0)hOzam#d#|`^p@T_VOLW6jQMSWfEURhGQ+TpT8!R5UD-VGbw(bm~=&;Mr_ynSv~8t)|`*1|OS$&8Kg<VNcVl{pko3Mb(h&gFn*F2;xu_B<L(u7wkKZ+`$KOjD5yO(E8zSP*1KIx_AWLdU_nf=g_vJbS=v@i1ee=t-aLD<>GcP8%;8T2YJDlT={rHGs9VolJW;IN*Fqa}i*YYL4s`tXRgb8qZq~{0@M!^uRJS0$#Zk`xCgP?lS4IaIHf%!=l)=$6|e(ih}^COh$!}(<>Xu<~|~QWPhN111C353}JzDT9imoiJZF_S@yj^9c^mO*>Dq{5%n~7)%$4}F*M-i#$ywH8^I2#_Ew3aAfs$nXfrKB)gy4#?!!$li<5}u40YyqrA=`u(MLf^f)y!|Nmup{h=?mt`a)(G&TmT>jX+O1|7Trs4I0R1O*p^<#>2R9-%Y@~Es>+NxM-7T&-tNK)eKgd_}H><BaUsm&$~YMoFfv)fn<eT5gb(lRiLv~QXeyW9$nHa94+SdnQN^vlQeE3wWg1{Z>yX6xO8aK%3eIjeikhs+aAOI)k@byP4m%V!tLBgmphKS-Syvt)W^)QY=(JTnzbQ!o80)#e*cbPI6JL4h9S?jot5W)%g46EkW(KsN8>Ji%q=_mKB~6cNqp3=2>j8}_w9<7jia6%@N0+Z<~|lSnXT;1an`zf4;|6Rj>9)vKDwmHeAJZ{vY=zrM_ob406MzF@6z`(^nFb-`F+%NfNs;Vh-1rPcTFD?lLfe>-8P(Z=A*7N5Y{)xo+m)x$AKkW(?|U_?WaB(Sl=zvtnZMNmXB=*3w3<#nx9Wk?h7AgeqWr)KDyjvCiB-{`t6o}yQNz$MQo)VgO6&T`&(!?qip7mk6ojbFMZ6N;_knN(#>S(`#7*`x#eTqaqwLqdk%1H`Pg=(MjSgPV9*^`gTVN7OQC%?^;LDue9WB^()7`s2F;bz1qVL*?~coRF6sGKsWH`8aa<W^#BMEpYlQF8$K2MD#K)FNVlp3>*0v9QRQp6<lVjTuR=S!yshQ*hA5&AB41Dz8`XbQR835Jo-AU|ETRygpZkzeIw2O7%V`_SizK<?hHGNF%@5p>qdq`G&Y#Fk)>!W(CqpswbTKsf<?Ah76^il8IbxUn2#V=F%xH3kyt`9klkE!9U+CFv+hUzvNCV0a7KB{G3vzwz@_A{4AQc>6Sv1h0V{dQoXIOueIbgkbJEDghMx}|0WFb!(&sYaOH(nmcx`+gtw?r9N6-Cag19o0tL79I62S;w^=8>Bj$OK0U!M7uO|m**Wbb{0OG2UqlN9QzK&u)xmjSnya{x`%}xsG~|ez&SP@b`eKCTVA+L(KS73%SYX@5NMQAsBPKz-#!1WnZ>bitebzO89~%#*GK>D-dMReR)aV?$kwR&tEF<mn;KUfl^xzxZ*%PG=mn&yCrtd%iSq5`JzV;jn}f6CW7q4tRoX$*daG;oY|P}gj~ydmw|sPoW)nxZ5h(~qXQ&sckC|C;TRy721sKPs`7?Vy2D^gWEZt`1a`id%pdBCeYzA;i6lJL>#yED2(&=n?$qj&|nm#5DgzEb^aNM%n=+n}tOCR;*y+JIwy7EA>UGaK4YF1*7(G^yb8!e4%d92zxdTBk>*KdhVOvfyM`F!j+jNL7z3BXj|a?G~>*1T?62WWNldE}?l(yg_omFk%}4tz{~%zV@{#8PYt+4hy&%{<YPu9>TBBSqFKB)#J{9bs2!p>8`FE!7eBWR4v#;F>8NOHmAC{=4sTjbx5J1ElzBc~i&2<zC*qnrq^u(88`Y9gr_w!IX(z?Q5h}t#s5KG4uAE@TWksLoeoDbTQVc#0zFOlicGIiBcs|ul7Vd&BET#wWNzpqE|>Ru^nt{an_244O4%o>J7{lE#G?S1f`~rnU0do1Luoz^xu6yq*j4}R}GGCnfX_l+epq2{Jn5%>R5=sf}N#^ACf|U3$BTy`UlJ-IUzmLKwL-^jU$~ZU1{aQpr)kt!>&J{euV%_%=Drquc;AeafJm^;|dp~N|xP#>CgvV^{8H2!z4kgsbyT+0y(}NFXKxunqB8S_YJ4raxnKmM=$J$nsFqtr9Ngp`d41q0hQEIdSmX@Gna9llx@k+Je8Dy>p;I+H4THQaaAZ#MQIQIyKSb9zK<I7g@z$V&FI2QK1a208b~wM=qfCYF^OhU7W78gYg<wiwCWK=EpC`x6dLStuvaHq1=^hz0-eAezBn=TNJVfwH7!yBLg8lNP1}OAkSTy~2g^fS=_z3QGJJaIA((~HtcYdc+Yzq9s>G2eWKY(Y4VazQp^%&UI;J8P0||r=ht-%DY|#(e;vq`_25yVlR1v*BaId6eB{GF#!#)&zCuZCns(Oxsk>dAO`@m+@a4&RwJ|4PDUt$-7R#(To<D>r01%%7RP=;0vShNS$bVrfMNS-Lm5#V52bzm<5)<a0HjEuJa&Qy-0Hdkaec5|`0x7b2sU1N*d%Ugn3#4e3lyO)Ze9igU-1nsSgv}b;JC{N*`;BUccHWifL)4*LKWPw9QDPh||Nm~YN;iM}`RlUNi@~PU|0U`ada3_B9gfGZfY`3~BnZgw0Z^&x!VD=UC3q)Oq_Q236@|>V?EUJS{_y@deLf5jb20O6FP#LhVNrWuO->L52Pq8Q`qJY7aE+v2?+&cIv$v0vfjxr|`xA4H&Rcm9;=i~?yp~+%!N+^6kkwbwtNL6Zkyk3IF%n)3Hs*xppQ?*(3c`SM$?TTp$7CB~4PKh!Eu%csxCtf!P8H`aXu03#6MKIk`IreM44+ia)kXBervm9hHeh)_}T-0(GtR&9*x@b%GFGLO49q<7msXz@I5S@ka$ps^Tala3eS)WfU$^h`p&^E~$QviHRU`wQLcjCy9;fNzv*pfY*Cin^Xn;A{*sz|M*_O#XM<{jZ*5H6yRg@lH1gsw)Uu>fQ7WAf9>l&`$$!b~SHNtQ88^w|8#gwehArigcl@x*Uju#y{sknJbjv*IJ7T%KII1S%YwLn6UI@Fec{Bhm}1Ul6Xz3f6|SFC_s`%(jx!DPdv(k}GG5j{vXrNNFcer7I9NQrEG47O1v9;^$$#VFGJG(lM0+!36CHPMLD)em?Ryct<Sc81oT)AoVv{DSIjb`HdsPnKs>?gf9d{EK94N*vuv6J6ePbTp%5#gJ8WREFH%Y7@wGFC<hpnaYl5%{w6}TLwv;&^tUttAxW9Z$Zr%YctSf}rZhbu%~S#iM@)~5Ygxf@%HTvI=_F&Wb(DM#D)<UZ6Udz?-yF$8!-CGvpd%^^`MKCxblgk41H%Rp#QiyT6H4&gV3<-bf%l0|tSfj8mPUjns}NWnUb|L&&Zd+_<}xNX+^_{*&5a8X42zYB5&<dWh)<_0)+NRP7ViPcTLTee5b}?qj#))W4VZa-jFN~3jsy8AVP6m_9>RztUDhR{i0oS=Sb=tf*2}LDFi6`h$3BT!tPt^XXHallWjUI%R4$J2JTMDDBVB6Na76HQwFgF&waX)}JVp_#4ZVaPfO*jZu#}9fR@c3RY|8XE7P=m5jNSsHJX>7k02c)c6O$B=SI{QU<*{SP47}ygb|SMPyW(ZES7if+9gZa&N@v6-E6~6xZfx}#8MNtUnM!i3zbp$fd9dhE3*Ip8=^1L}kAz|x{}f?SEy5|q+`@9jV`(W$WnzHjn3iCaQ?A@Ij;n+xL7t-Y0_2ox>o=f1+i@+Ih$_?-&<in03er$hPDeb3IPsVV923&9n8jQTpI?S+2jPCG*lF}W_I@ic5h2KcpEXB7pfIqYVEG6yBt7XPf46*OP*Y0=0`64onJXP}A0biu;t3EYF*><6s|f;;z~t09xyo@n6mBfuI(Tnbx&^Vw{7S{^M_Z0SRFMqI8o{x{V<KIFaAEZahLO?Vmgf*xC_c-U5U@Jw0NLE@bQo?d{XjH=1k4f0x2BHho^(S;4)Q{Z0Mi@S6vAUA&NWPF7)FKnk9oAI&|qy^dU!Mk;wfWO&6wx!0x5%O2<%5V3kZY(ca**V0I$4Vp)7s_{lOGN()UHYiPIhlp&dLj2ZM0RE^i=oUjEh$l}g0Q!w!plR%8^hY&!CH2M|e|u-;k_g3A^H9g-5%4iqW0GX7@Kqnr*INYJ<Om$P8Eq?KUu*LcXp&Ds+f7&;Cxz$|U4Q}&3rAnzR0wLS{tgtZZvPoymtL&4&+3UW=~w=b-tRDr<42FACKX-mm4QcSwaUS}Y3)2?FJQkAs*ch7(KAc803P7%k*a5#;%Oe4frox(;>!V?r2j&@0K5nC??-%7_^x;5RD$+5!b6HHAu#^82RB40W_>lAe3wk)xPWwWe6cgHpw<1))hrl+F>KNVR2XdP(bknsWc4Q+}jc@sizum*CqK8gS=a|-;{k<MkcMW~Vb%@g{KknuitdrI%<=lqt$8KpL2W}`isas*h2tu~XQgjmDo!}7#-d@0;{fHhIB<Ss{cvh>kAsQ7pcs0A0AZMH@t%UNHkAcyKG-iQ^wtwo3<mVS<cb#9BOcL_Kg*T+o@q^W|k_!UD{Ax3;PjxBuz1|g`>T$uK&o)!w`o<LEB+RkJ<RF01p6Q&RfBcm1ATJ*^kK@+IM1dAXHVcNr}++C^%c%W{Iih=wiegWcXgaP52TtP?LC}j}u?x8Yc5wZM@5Jn|N5n=<Lqjd<*oQQWQR|Zm8@;28g$g<UTj*gX?8J$c>_JmV(WHwsj-sZ@<oNF(GxjA1-Z)1l-IqFXbt~zy2yGuX`$5bV#JSY(Ozj3edQ*1?ONR%_PIWpT2R!Az1Vl1Ml7d#FRgQz6JtuGjN1&RW_jy8u<EkqN>{6P45yamTh!AmW``Uv6BGc#b21-xvlM}z}m9(pl#XyI~Lie=~_;{z(4m4ZFA>tR{PgU&8%Frb7vfwm6xKK6bP<58^;|AbPs`U<Q-lH{zAa<YkU8Sn;Tt0+MuPo!9`B-W_sm~v(GIKkJmOHYMO%Yxq5LcozV1DAM<U*V_fvJ)s!**N0uWXK9M5)U(5V(lgfL17VAeg}Ip+)_EpkOEuSJ27h5@gu_c6;$B^BvD%{31$p78ssV~ZG1pH$DtP<Rv6|MF=^Vgv&KVtOny0=c@_eW3?ljrm4po4rn8dU>LPzNxRe->3b;cnA%7RLakOhZNQgUF<Q4OW;6^xVfmwC2K(_|$i~6FB#E8*l$wW=d2h1)4ia4ec^pHi1nF)o8Bf^hhC!%Lq09Zwo5r`JZJn6C66p8{uYa1|WN%=#;BQA)EN>E!CZX|_YrvHRXQx+_uue5bW^*@v#L4Nje&Ji{TxVH8vQj$CD$Xm?3o`U=OVmN96%qX6tfy56;#7rnQQC;oc&{m`qvEqp$hOWnW%le`<uE2zcY*uWQ<P0k)JHcGeYxWg*>XBP0rV2`unU79VKC>7*2a++V+>+2)DR=_q32lpI2^FM;G+~#(s3fEi=K{ZB+yOa2-)MJMzW4m{!@^PTeHpBp0~@O|87G^T?n%=o$3)&N_FOhCx&-&4I7RtT`pO(pdHHDQ=PPY~@rp6{A<SmjVVOcn!-Fhj2)0fg*%TB=!l3LZ^o5ZE_eWngQML%$ai9{*dJ9MZYbe5CrF_y{Q1%7N5>atIv2^or_SG^T*uAC*V{|gQhCFrarF7;>{lApEq)@*z*pRR|a5^i21gQ(mz+A=;7!232YBqexvtR~zyK9=lOb}^j*Ay?dwA)vbhEuT_R%ly~3tN3<z)cc&W2<Wms?3_H7G;IzwTSf0*(kDR01?qwf<2F|f7B7jCTFyq!;hqOKpw7ijYmabn_gyJW@UE^J6;6INT@fYut7V%^68JlSp(r&T`K)}jU)b92u~gRejOn29Nc*FyOI?Qw|lC1%?P+C+P>FI$)DbGW;N%dh?;D-w0Ne9s<?$6m`DXSScOjRC&%?{Ma5jLqGFqMNHQyeS>Y9wt_gMiMe0f}2sTwmCRf%jPaj3IUJ`1`s;AO#YbS%YnZ5Ed-zukLc&j#wYiLzPV<p?~rA-{BQ8jwXiojb>qF`#*_Q1GTI=>{xaW6q%gr%;T|HA``?^PMj$_`Rt<}`Xd0f%w^eI0ocx#E}QIL`^)P@HB*vC)77{ImEFVJv#qb)*Oa3)|M&-FoCSi#}#8J@5MKvW!0M`Eo>lk!>?nsD;z3>@vz#@huWpO&NH*c~a;s$;0=gO0Aqr;j-g(`uUEqJVFC1mg%drk#bZFzwb7Y!V@4v$_sR%GpCg%;}|IyZMhVd12#{ILLphWag7bi24!H019OG<f-+Q9MIidFlbIFHCROE0ap%FCIZ{U@^P6>X8<c2id4)*mA+!QDD3794!B0!F%u4?9@_iIDB15Q#w9Z!=oP;?kvpY)G?hgeLH5FLqBH|W=)RC2)$#-3Gm9A;dR8VDvBwAX_D}NKKyFyOWxb?kKpY~&1Fq#_D<aVR1n{5xu<KH5z%Ly5-(+z)-u`=kUWrHe`!qIrQPbSlKYMkBS3^Zlz|0>~7Xs8<n{cY2NNtRxTqjB@WOJhqhV;hpI3D)vu^S9aC^lbxV_=bUczB_48VOr6yjE_#7R<ubSa8!#~LKkR@3ueRBgnDrIP4S9f%%|aKFCl+#pol&%li;xMEnTwS2g)G6QI`Sn>#<IehKGplXiG>puA3np(N|ij8<VIODN(wKv)gL%PKmm61MQoVfLY_6EV)^37@9+diQ-f-`RT3l2)0j@B(}+mfbw4X@B82h?f695O0ZA21@q16^Y%f}VmeL#xXeg(TEYe<pkgn~EO8?82CDF-eum13=0iaR!2c>@s;vmK&F3<<E$dZh$jwz5H@W3OuEN_DnXszb1#H4nbAnLMwj}T7^Ih>A;NESY1&+x|u(~=^Mz8n$X?adc2Ojs1$B@ni^dc*n(jPZB$e1l10b5@qg>8sXBESfRTBy1{iy*s9X}0D0HjBXXIrGH|vuYE@9zCpc7~tO#ynDAS*_fA-<Ah{}q{e2^9r&6AqONz@!UILlZdh!cZ=8F8D*ae%$1b;3W@pU?0$dyK6^m8IRHaJ#b?MxI4_>8HlYXf5U=;b%M0gLPWU={&=&(1kC?g>hUE7R`G&i14qYRxoG`><*@u5T`=q7Icl)Xj=X=y#*d>MW%f&Ovd#fyDG`WHV9m%_{+n=jR(D!6aG_!s82u``lH3e(11)DtH=3r3{a%LqkM<<aJ`@lau4VBqv^38ZBkoLB&TNuQuYOjm_3nbji=;WhL%vh`oecrtj~<_naFNF^b5i8q;T>Pl2O=wpy|w5kRN0D+*E`v-X$UYcm_AV3rtE+IvW({c0VUye%LLohJZFL9%3Ci1jm;C5ezp9xfRJZ94L{QmOA=zy=KCtKo9*Z2K0Uv9n@fi@FAKr<lm3d^K#@P&ADm^N$UUf$iPB9!<b0Cc)>`yx`sQJ%3}r0sST-Y*N|VOY^?^{PUI$KxN3Ge?&isfOZpgxKcp^Dp&fl||W%Z7%-qnO*}Pb5yh9HqBB!h!=S%-z+y?uM6%|6V&w0cJu$!^)B0OEJ>H<Sb7SKP7eO068FpM5l8?ek{2)mkdn?UZV-_q0sgp1q~4%jp{HH7deykAW;Hu6*55Ys2m~noYvobW-2*^`hhNOiw(U(#zV$S9uCnrWSHd2<MJL4H5zaj5v|Cyg(bu-}Qfl(LENaQSOON!K8}Y~A0oH?ID1j-nf|}|3Z~2^wFv9o4cWoFPNZF^2ceQ+3P|_>Ylf(wuOAPkXet$RHGED`p4lMxBMyr5FCsU#`2GAFmtjO%MFIw2?@tS4ns_a9!VGu1_4psLX;;j$np25$+nTya&yVD}J&}iX7mxmZ{s*YOt`EbAE2nSBe*5O;Jec`WWcRLMtuo6Mm#d=R#GMRYiPy1v&#ROw5iraq0R%U$Gs29Z&{Y|se%4<)C@SrxePx?2D0>ZbZv{CaK_3n2@jO};$GfnG54X-|*dJ1XR{bI-mWG48SY1Q(|T~^o%fUs;(zHBn!(zY4cD<pN4cw;p*ZDBw<oJVl{bkd$TtsUR&Z)T4H<s{?&!9D9u_6~lXH2ij<*$F7swCbI*R}#My3DoQU^?SWsAd_hnzL2l+?r8f$A=^0dl!ng7B8e>|(Qg7aJ*xE%Z5ONw%EZpc|I9T+x>@^h4QyDp?B%H5+y)^?TU#uO>wL&Aj54)qw<8%Lyqu=2ONpUs&)mptq1o=%B!o{z$qnYtx`Flo*F4C~*Izvup17`W47O-=baY<i#maExd$d7OtcReXZ~@EI;I_E432WeL!M9eISGFxZaFONI<=(|vK)w?}RfIFTE&n{A<l%nfYnYDc)ULF@a{d=xmUXs~ji_3gP6&PCPtP(jS>c4@7}7Iw-}Opc`*H3)+-d4&`t@aZlve;PVj_xEZz@ub>!J-+9h`^#S1n3tl5tArh|sWxHH1gw)Tzi~Tl%dob9#yc3#33O*0|pUO9?cRJwzIXoS4|YG0na^c79<c7N+GZDU#1Gizj0hU>VcvSS_+musAr=#8yKxuiIe0iJ4ue_rtU*5y9HfSUo;D$yLo(xD|7OS>JGD!XWJxKUCw}X%<zviIeybs_tKVrFmmKc6GY-I$oBI3fzlEE>_fDkXFE{jCeloBfKfakLA0&&6AakS7HmDEPPh|{?j@*w&%jKI!ecoNPQZ<ZEFu(IhrAsA*Uuti(|RF>^*ODa68n)_CwqC6FsQ=#BAm8$K1=Q=kUfQv41~y)?p#y<eZw(Y<p)y#suf?${WY~SH2xXlz}kv^TopElu<1D$@4JENrGs28wNs={Y&<sz35%`#rV;j!=>d_i4u<%jnqp|?nbD_UVMgxP6U2s>${nBz0s^?qmdSUve<&@!gpLM+T6PJ_~?@7cb5o7zwqy5sWWNC{$i&@ip`@D7&`X}*;cqh(&Ov)I~b+xkYSkxg4Z=8Fk_LFFfpK&%3POP8_bN0_`mpU<?N@HplSBPtN;T=mMD8^_rJROf@B$W%B9={shOL<y>2QEH<DmxSpNj=+eg=xGjehwYz$F6tNHKl*@MIA^TnTyJ%55d1VRVqAsGukc6JQ5+)akVHR{<&^OL<rWAb994*^Ws7f`p8lDCDWYpWw~>=V@L2X89~BojC4T8Hl%zS_R3qgO6Eyhy4=^ZWIy;du$RuZJrzn*#ZoJYAu-Y)z%v;cC}_<JN!bT%@!UTt?OSa6g9=3K5q^x99^~b<7&~@2q7-%W}Y%08%Pyn%1kfLs~g-9wtH!689@QE9b3XB-C1Y<x_UFtXzxU%oojuX=SdldV+tW-K~4sWc73o?zo2}ROL?C>Y*x72sJ~^Hs8{Fcol1LUTfy@de7@vC`CF7^}B;f`{n`yHE(%4;zw&*fBRUl;luGE7J)T&r_0?J$!v6NLam=fT;!~LiPALm9@et$3WmjFrd+A_uG!d@KirI}x9zC>VuIC>$rrTn!Nj)@!;DimWx+Kz-&<+f#3Zt{<K@Me3ta?Lx3GEd^(8AnZ&&13`QcMRK)c_K$Zbvi4Puf`J@cyH5cO3<ljkJ?SIHKk#u=(CjiBx|;c)WL=*7G|JZIAz#1Hoy_BiR((0t0eVCB>=fA<_<lVbmYiI~^JXxYH{6S?=vHvdgFCw)rB2!XAtRRkW-o{7*<hAI`llRg`TXj7^NXSRkX7~j2TBfldy4O?FqV(+$cShriokWa#IWHLz#En|yiHaoCbae2Kr2np8Iz0r(7xS3-+3*+v8dgsrmckDj3<X}5C-SEVZdUTy2x8}IB23s&~V{{6{*c+^5)U4u^4*aij@2)r6-?Y~vY^gOYQj#kEK0NA`*%gBxY^VljZfP+O?K?Ni+|AZatzzpr-AUqwB~t?OAf_1Myx7(mxWk+_v{AQT-q~<3Hr9nqT6>e<qx_s?$<|cpj2;fa8WOlI0|9#1&Pz&)BQ_S>G=gvvqu~X9e*(T@xL9wYTrBP1oGv?|R?DI99`@#){35Jd@T=|R3&*P+N49!+b2-tMFiNIm-u2eUUfnW@t%O%U&DNZ}lDhKo*XBH)f08^FAOj7^?T_GR%1r5GjVJLy-O>NYsoknAsq6q8Kf4m^S##8Sj-Ag`BX7UjT@y1|h<CZ|Wm{E*ZnIu@n&*xPqaYHJ>s4TV74ikw`~`aa@6Ni`v{mLid|Y{Ma?L%0ukYt9d7wnvKawYz`sQWP7c1Qc3M`g;M`<T&SOp@#M5(f(*g78YP5-ht*C@3t0}=9VvKwyw9XDJ{!&00l77{`Tw4(r+Dl+3P!VBKka;F*%Z@fgHQ|sz9tNLD&zecyFo>w~wt2o#~S>{(x_>~A#+&DBD`GAg1#=n=>-ej-4+y>$F9@R^2VN1`OIfO1G5)+#LFiJq#u(IB*@|7d})0;gu98;JW*f*E<8e9<|^6P#|ugs2WTB-z_kL??jjckz+pj~w>2UP7vtPbqgE;ib=vct;kiA+N4*7fTjIF6*1kw$j?<~Wd;i8+XMBT=UJ(Poo+SK|#UnB9|xy^!zj<cYd=hxYxp+ErD2wJ$n_v2k_Gz6VC2CIV&_>-|oGStgjkI{I$ajN}N!#cxb}V;76j>CmfqiA3OgV%H#NUL=c0&bqde`1JWToYznCz|KBhiRU5FT1@TR>pO>p_*T@yy<Uf~Gl+(EsPbt5s-rEho2p_ze&9E*hYC|v0Ol4hc-FW4<6=BG2)batTLO>xGjvHV8Pm4;vfls9c5ZevUbfFhkr)|QIh5UHGmJaWO0JZKXh6AS<!`8Raw3NcCVNPKS7(b$-=>I(Bb#n{$aBW;&<-{D4mQCm&a^;VWl-|2S?0EC@`}s`#+${z@&g*K5hcOY(st1llqI@?!=-uc0<-65v1Joh>B&sfEpnb~%OWJ6eY<>GTX@#g^Y$@MZUG?NSMQDfOcveI6|?0t;s&|*rm3g4_G6>WebkZKptkBK&NR>be2y<T@zqVWb)PUemC+4VNmVqS`}7xPFG1*e@%zPs#f6=MH@wG*jYWMl&SIs}bVHkS;AU3b6YV?<e-@6e&c=ke<iFe;P7s3S=s<_d#2gzKD)K?P2Zf(vGcaqorii)M{=M=d=OLDS4Ey`=gR)WD_L)H98EZOQ>1Ymhgth8~mTl$pMpkfPuwrLG=Ry{*eS_8%zwYGyb^Y(l;&7LUFKjQv0I_&>30s>eJMXknnX*@}pG(wN2XStaNRqt$-Q3Nz?t6<_uSX}Yn$AM{GTU$3f}4C_UU36b4j28!5Bxqsyk2+kb}!y%8{r}}efyjR@+m$50FNhlivmZeV;p!<Z%)9i93n5kJL|rpmRLrt=IHPc$@KMV3;O4akUXANZR0eU+@g(_BTfw`Q#egONZle0m->OOX7U~?A4n2V2=glU9-GIl<u!8`4zx7mW-IgjHF9Sb$kTH|0tVJL3%sKUxRmN!;&WRFl?lEn4c`kBE_xBI@F?-xLpv^TqMGz=<*b6$aIc48W84Z=?!F|2G%d;x&PrE1R1`!>$Gj(;!Rq-%Pp(A)&1Tmk-f!`8eW1Z*KIk<iPkCJkiWD9Kpduz@{w5O$)MQmV_uGPH^-VkXHrfULd2=?ueOm?BM<9eO54c!X2UobcUei8CiTVAD|5Gf6Z;w0=jQ!gku{}bIB<reYo{XWfI2@9+rg8NA@{psRI*PQtJ%{eANyO`IwR+1biVfSV*8nm`=n+BcwIfpguERM{OqE`og1K&k$($b_ER`HMqq3y(%A>)Hb*!J>I0tq^cF&u18*+IsW6)Pu?%r&MfaUu*_~ZIO(yM8a7<B{qA4W3v{@{;kX@?`Yo@HCJc-e734o*%dUtENyLm>!5fe}n~a=?o>FeIG0Lb?WkYj|?LlBgS&Xf6D_($Otlyk!aAHBZbokGc{aku33aWlJrtdIGQ|yDD{%>_0K+L0pFK4h9xtXG9@ED7M8n2lSOpO28AXngoVq;VdL@-2#=(aS~7+NpX-A0O7`<BY}=1ksJ{a=`|&X#lL`?0bqeF#&IkNBB4}>-Kqk_i-r!|xsnhf(Wte-P_yia?~U+my9o}Fc?l|$6mJl@Rb|u3{X)tjsT3p$lORJv8VMDgrRX5#z<|Dn^hL=E)Dlc2vplgp9ByPGUGZ3nRP~6Ql5U&OoB+b9vK2u!%3(~90tmZOkboh9U#v@=jWl;d{VIJAPa&B>K;gk5OWzDbo<t8&%CYhkIB@{{1P94W1YL(|02UATw%!PM$Myom4jYxgzI-uIYk-7G5hIBQ1S=eWxEFyp3m_}KNuq}BFbbGuDRbClnJS|{5j2$cI&`IjlWSMB1Wil9<wC2%(GE_~Wd7Ij7zgb7aqy`!`~>@A^yA2HOyZ}SCQ}@D`7vGVH=QWw=-`v&F6Msd!mzLR_=QI0%5;QbIN-zm_j;hLyjG3oq^ohqRx$xR@;WFCCJ3ut%HSvAgfc>ucP7~ET9h-^JwUEawOsUXD;Hmpe$7?9K?KqF>`lPY6XE7`(WC+)7pGWIrY%)mf4#doulzZjPHGOoOH?~U<@ls5A&>V}x-m3;p14u2*=?ngULqT5C)6TJsUEA@t$iJ$ZXA}iKS~7JASysf+Z7YtM(G!G(NM7EL{zxs+<T>^^iWa_s2N`%Ia$&kBe)I7LJeb7n%&z`%Zn!xF`wPp7Sq%BjW5y0EmSyzKHb6^tV{0u6226fA7DRK-;^G-RkeE>-;8f>x!2o^KDT`~L}=9|W?B5AQu_><&f!fV6gYG_;-0RUeRb*8Duv5QWjMG$8OzRJ!oGA;!TlNBa1W7#TQj?EW?`lG5^8RW)ISC_&O!f+{_mh@n?n7QH(vFxPy5J1@Lt=hyXwz=qr}<J7`f?}75+H2>d|g;73X(0S;v0jW{fbp<R+(gxrDQpRJF`5O(psusCsD~(6L5o;mRt=)Hg0$%{l?@hT^R){;3}C_QGV_@dxO2|I58nYWP<vl;6<)(w~m#|Eux&MXucpyC$wgLh5Rqqmn$osAvKX&+RJ-ky(R}wyqv^)^}ZKaO|Xu*kG8cU*9PZ=vZ!EzN6-?Yj#$P+8?{)4{^ExFdv%dw=+K-*!A>!9vTCyN)Ej$XA;CcmTWieDGiKy<>J$&nLTN0#n2lhZIQO~F(^PnYhbN?ji3B2{_Adht5@aiN#0&w15DI6_Ld+On)#bjh40R!6*axW7uvc!tX7^fKdho1etbG)uIP0u8BzX&xRE!YhCM}R{tu|<Zm&wBy<MMnTr;0ClCH-yiFTJpIQw(QE;t=unQ-=GG&dn{X-yl~k@vz`e-_3A>4lkB*~D%d=>^+zFI4KY;Y-XPmU_eR%dHDBClb?E&FF4c2)6q@Ah|jlzUx7eO;}^G@=Ve8?4P<iZ`GQv?!LH;aNUX$uI~HxPz@EPXzji0*O-{IOG^3!mZVgb6J~Y)dJk+OKg}9u!<(5+__{E7s?iQo8JbKqa=}67zU^1fr^8F1r2gRd8n<We8~11X+@Jd<+x0j4Mbd8?EZ)^a?j2I$$fojqcr!6)NaAg#+i8n}uD8!4*ghD$K6_;{a=d``@FWP5H|%HUXr6&dCYe~JJ0CASed`@Er#IFUnFjX#SQG2l#jc%M<G{5@n^rLKW1Ev0WU86iKqt9_a5v@8HwOjc@lBxwYwsFf1I-qMvMU3Iuky2O3V-zl^;nO(>-z!wpcJk@h%VTc5@{q)%kr<1T^*dhTljIwl1@eaxizfHNWZ4|Dy->Zay4MoE1ug!r;@rW9E+rJsTuj-bsE&=*dlq?r@k7KD8oW}cEH}24?R6CmuI%wRz(U2tul{Dzq;r(h;mRbRJdX+j<vzr{A7Skf%~d!`esJ6y+%-bgMkUO*R&B2rX(AfbFtn4gESbdXD1FLBtX+38DzjJaf$$Z<$Ox7xlzJH4bR3*w+Wqw()Rhy2jwcs^rPN}(C}_LxgFa0f?;rAvhefaz}0H=m+5-ln(V{jE!Nft<<!f{qsZEGb}7%|r#odE5WJ;&G#(61QB0VM!EjueMbg!RvZdFtinFigk*etq$0O%Rr0<58eUr^Lej%QEc*QOF5r`1<K<m8q6bC&OuI({p1q`oPR)!wtYN$9r+NQy1R*PC&<9!lGS*RUMrv7QI4pvi=DsPCa+iEZShzaMGkBg?I-gx8tqGHNc8f!nQu(Ex&dMQ>|{lr(v9{(^*$xw!XSq<}d%Mm`rhSkq*uf7sTC3hkXh~`?&8tzP!dtu#n^R>dxu61-MgiJ#N7QkL5usQP9NvT$UPE1r?J2SqQ!SEK0F8ndX6~V&j1|<QljgO^;Z=4PpGL`;l)E`fSn7dsxkz`+@6=HZh?IU4)c5!$0XJv11yr)Z$A0~{E+9g^cMZse|FzbH>CIv>M?uAPKk9+ar4sXtemHv&r`nq;a8?MFfXFuN1Q_U`YFNN$}4>X%y_itp8N0D~Sp@t)S7l_`54mB8|+#KJGNk6;IH(gDr;k_betF_R6rrW2rLcx7N`<1J?aPTCO=(@fmHU&{O6H$xd@LogH-?+>fl_zF0Xn>tDE!-fGIf*7cFK`fnSl$K+Rn4UPE4?kiZxYF&$Z#3YojO*{pZoWM+q7*yeHnZ;8&5PnD)P&*(v+>B)%I5iXw4=Xn?4p6cm+I-Vs!dA7}@efZkuvgWigJf-9%^Lj}A5x6qaB}2Iuvw%I$a0KO!<aIA;OQ%^x{E2IqX_<x}NnW&J7S64197{_MQ7tfgJ+;_MK1(&<Z9@x{Oc9Q?_Se>Ew;YH|{Ls=o60T4H}s&P|<L#KkIKvs+<!-3))-J+L`?#U-ec&&RpdAm*l`CCu<#-n(WyXK0)CuZC_T!TL?*ME|jS07mMlEFt$>eo!x*0oXqe)}q+uXg}>+4^$)j`|9r=WgzCUP{qWB<`vS@a%=Ac;0S+TvO-jXVVVfiPu)$iX89`JRV6mf#pK41PMN-DcyV>C4tlVuabIRKmd5AmL|gY#JO`v~>Nn5FmGR#=IYa)Hw5)tmSjN4DRbX6x4$G*veQHjp9FTIOO{-@`HRCJM0+Sz4p1xh?RwQO|Y(*s2ukDW8{=+wJw_yl1tvq+Hng0YEe1*j*Kl!pmwe9_cmb<}tQo*h}V+9xo%SS^kw4aWvWy7%a$zMhb@Wy(nwb&hCeu|6wuzQ+GxhQIn{TB_zMT(}<5yEJ3WJhGirD+^)B-VG0l-6iw?cbXHTep83_HVQJI<3Vr)6E>w0V&jT=pR@gc4fVWO03_%xeKLssI*fbi;6EJai`P}B<7Q9QD?h<xEROYq4((Tu%9J|%945Al<aR_KO0W5E{FaKv@hoMldHSD_wmae?ok_SK2^mqdT1yeaC{#+d<YwLIB~dZ(O;pf$TKW{)pl}@GvR|W>5u#!QfvuLm;U^=;)DPpR7IJ$PW$$%TVa%%<EaQ(GTl)1QKB3JHd=)FGru1XKiiwD>khAV6#e8Yglq>^r`sF`hct5{b`WZB%+{%;HhFH&znFvOaC+*<2c_#+2EO<#)2~g>92aN%8u5PTWAEy`J7x%xpbD=^n(6gpFzLWGOOPUa+!>he(H(Zu<B(l3#`s|CA1e2;k?QN!U8i?45c5HnD0!sZa5O0)Y|)$uORQKTDc#GuD4lC<PvHo9=5}UN-*=DIIUbG8Ur4}F4|;C_aAui0@qX&LNqU|491+@Ly3mmPb9`&#2kI`y&*j1MfUC5lt>kj<Dseo{)p>YxfBnCI{Xgpxvwh`iha`en4&_+C8ds3+`XQZclV$;FwU7V{4&s`Agn?4IIXm%{YG@NryM*sp7<nX0QTl?V-bG&K<KSA`2N(e5l2aNSqmr9CpIi@f2pYTxTBoniE7z0hxRf3V;R5$|Z3#oM2FdkIW-R6o!}k(%#}`h^UZXYmh-CZU-1=ExQH99~``!49gNW&p$=O|4wYn13RyjXTgK1*nnOvQImBT|PyGfWkshK4l29Fe%B(uUDPOfcy_N-4Pc6^i)3V-8QoLn$o!dZm#s%Y4(;rxzs^aaZShdHpN?Na4kf2vO&t>YiWiP9}y^{?^lVrV|put#yWlk!pLaEVr-YemY;#L8>G^1(hIEL=)w8vFw36_+eY5h#6cD&DT1HGkD74}MV*SWrJ1yT?p!EKOe&2A{Laf0V?yW4o`JJ9)0%3Kr`WmG^zK*fj|v-RAx9*!`%59J|&!7^L37U1nA72LJjXo&>pHrk^UO`0(*Ro>|bSsvU&Ne@=MTo8gR}W)Z!)=#TxRu3et_IlHnSk<K$^)-7H(hJ4+=au(9e?a^d<tELQ=F9q)EiWuvHfSb4cw7HZGONi1B;*QhtnClcgh@Osu5s_I|w9S>d==26;clr-YQ_jBBgZ~9a7dU`frGR9(&Q>9)cv4xAQ{JD>u{CYlrN{<OEykvtComxKi?bZMf=OK08aT_-9e~yHMrXbsXo@4HJye#5ozh#fV`gWzG1c`wXYYord0_MfZac_|n_cCyyp_J2h+42_w`Hh@6AaX>`e-Ay{+Zn}neb`P*o`3}Y}M`apB+!s6j3te*+A*_wq4G?l!jqf^Lu^>^GNzhy)z%X#$!W&1{eU0PaPSR^Q+S7$aHRX)lBo}(jD5^(l?(fb8V%3kr)cms2I%erxOPSau;_M;sW!^?f8rNSoGjjnt@ezx+Ma;s($H$^(v?{NtM!4H};4y{dhN=%HeV2P9m}_d82oiIxFNhKP%esyzotRZ6Cg)ol^-Z5h4Q^-1)8wCTwu;3PB3;$X#Y;pp3J7K&2vv=fn4$K^61om+m=^{c)!JWMX|3{Yavozn=kj+hhUrr%T;RQ8eoFDertXIn&v~U0~|T&kCT|v8Q7(6+)`j5tl2WOvqCj;zuFZl@MxMv?UUM5^-@`hhg%-2fSN?^D6_Yih_}v$x)KL+(utdn*M8i0AC!=e{%q))(2Ez3KhLJ>dQU&)g3#jHBWu%0qC!inN_9rNrYFS!6RazRR@2vm67RZF%sxttH3!2f0}hxYnqyaF@cNoOm>#>BpVN~7|P`ag=!W$t(K@tYa;7wA<_+hf{yzU?!mD+J8^w;OHn47T8H0)N};@Y+nZ94V>EQ|h_WB+wRKCL{wgI<s^0*h63`S%QXl=6om?~4Kv`d(xgrNWhFH$c^5q4b!mUuy!C@$5CQXh5Ak36lX&sg|7uM{m?!m9<G<EOGM+x;VHz!K$UTUuE>)PsyM&6vm2ly(|R$jE$NZv2A&p$sIW@ZnO3k*AT%>-~V!h0Vl-gfQo$az7C=08~jNei<d*uHuGygv7MfQ{fb)&n3`S!6vEflYK`b-B)SZYo;^;k}aDPg_IWFOhQVg96h<T7q=9f%b>?85;ACZzVhW|6+yVw(>7H8K#PAW&w!|>w^IHv^_m%5>!4)KqAtqdwZ5h&?DE1iO0)qDJ-m#(UoHc>0^@s)~(7D89f8K0uK#lZsTwhb;}CzMF8MyL*AY+f%(m~;Kr`%9NQ&No=l2B*UDqLO>rn$)9=K=5pYwR?%H$jG~jaokhr?_5Q<BAB{Gl8fDel`p+YU&W8_J<8#5l^IEA3HXrAvuBPEs}o2SYuaU9hc4P1r~-s2LcXr&A-N96R>4l~Pf!cwc3hWc%V{N;*qXH=$9T9V*3udck0T(^C2rU8CC01d%3bYgWhXC#24U@m}HBoeJrohJ&D{BB*Uggv7+fVa>pBoz8w$x&S7g6Sz<io=eL-LBS5h<mauM_hI#9jLnHbB@9^6$SO;<`I;u(W~IS#!`pYu4|v)KNpk+_TD%i{BPjOxxO5XHvmZV^IN$K!_dPtf@efex4S756g;v<TpC&w{wRIDdHYEr>)PM!zmSA%mxbf5p&dsJu03x@VV&cxif*p(y#=P&re_o#THom)_lge&V+`m>O+Ic_7CMrV+2dBl3{Q4P804C*bJn&6Mr_DRB@|iR(6{}n?Ki5xPn~Vv=cM~apZXQ90_-XFH_93)Wv$>Bsrpq13+{s)o!#(Z%Po^Ebj>C(HCQVz0j^TFWl(kNcpWfyH9@GY5-?$6<GY@OkNR3-Vfwsg?Hy99xBX3d>QC;wY(gN{@dq7QLOFOtQ!)r$gtDo8Zy&_ixbPk-B#+p^t)hS-MoqulDXAr75{QyfHU%}Gm*rd%3x4?bCy~cOI^9rY0_Uh>nWI*_fVC=<8mQlZm`|L=%Dd3A+bjKn?P0a9iI22>#5rLVha`UoQovh30A$^=N+D|L6Upjx&C*{aAU$!jn_ri&E)ZLs4gQ`>%ID-`Y3u!UM-smkjehY8rhY#!PU#Yv;i~dx?R;Np<TtkQWZ1T%LllM4u8d~`bKCX8c-bn6?pPJwlJ<Mvx^wHDd+UUXjj2CEcJ95qePa!BOj0xQw_@1L+<%krf0;nPmMI41t-t8~ixV5f;cbdetny#-W8iqU?s1y9IJ4W|C^H$d*t*~EMr0TwZu*V?AB9?7VwudSXX%xEKhB_Q$vI{ci-tr^y-*Q98wP~f$s1O+{e=QVer=8P;(&&|0qbKuuk{!LAok3RvhSP;9hoSY>>&D)6>L2K@AV@;R?B1k#6wmi<e4=EMx!618p+8ax{6#xZ%Rhbd;GvMCCPXiXBoMnn}B$h?H>L7DXFw_>J7L#8sg>h$U>^==$#=yX~#YUCV1X#o_)>;*6w%P<RP;WD;z45`7xw|@@QFfBm&qH3<uaA)MYrRK!DX$TyEFOaUv^7rAN1>8~PjX60m+LiHo2CV<XQtK}E^FY2(tI^392oBAm1HJzD&b_N94~FYwN9&@4AN2$x0HL(h=~8;jN)%M;F`%D1VC>ql2G>ArFIAW|8SS@t5!jdv7@_DE%)U%6adtOHQCAa#Io*dvud4v}o}Gic6<T4(@zIMZ`qFdKhr8-<Zt?w0J|(UR>7M5XThQE8U>o6Z+*BICL%&#-I@(ONYjC6<iXyn}5^hcodi7ocjGl$10V(3>*}sHA0<s>NU=m;w1>FZac>=rwG-yWo&Mn@K1rsLs_SC&O91XHq?xEx}zgO(dw(*7x8dFcq%U=CJM|5iti;l(OVdpdgf8hgG#^dTk(LQ|SwFq(eQF!~+n6;&l}Wy|xggF+|*)21s`Rf7>E_4BH4Qi6G;J#zI(Jj3=Zh!eI=Y0357q+DLb$DN$L436vB^st909jZY*57A9Cmo;{`k?pi<!kiN>N2QC-jB~+<QfmCt}Qi&FuI{8=dbt8(<l2`(Ss{8~*_i0ly4EPaQJ;jULhQlA#>ze3!!R3N!V3>$MRdQp<QVT`9kP<R1u<*c2e28!9rK!$5Qn-Tb)rj&TmxoNbDRNc~yrdqtAY_GM6C&iemGREemF|dgy%XtQ61ljTe>p0XOxG17ps3CHX{|WiAnLp_*YKN4&>3|jPR$}G7P=W~avE?Ki@_OeFuet>5l2mlH9!I{c6~6!9pQwL8Brh=y#f(@D`Pqqw+}qmZOK&taUnB|%Oi<SfFJJhdfDbd_Qpa#Gh{)Wpr?Y<7ZPpcYaqq0gGwi(ttG;BLcG)@5qeO>O+nGp*Dc9{sKcOdA?XC_cD-<fg#{=O13w=W-#%w#qArMDLV(Z{TpA8(;<0!s5P-#FD?t?;2h{K|Vn-qCGBp}kNSQOlv4Po&c3DycsT32W)!CFrjo9J&H)gq!$|eK5B?4o*3k?TNlcp$-TgV*?Sj)dH5k>2{L{cnOJ+>!QaU?Cf5Y;nCW?|llN<zsiLgA_iRtY&TM1?O>V4i=$2!~8W^Sv^(GkCS?vXCw-C)ZNVRS&D8y)<tWkIpNQFkjC;dFdNXAz@2Wa98$l_Vn@~{=QT*CkkcuH4Z0rt&LBC%|<Fj1Zx}OE>=iL4MkeL)Fs;8P<e2L!+650wf!M9>;lB!SLR-57)AR;?jFft#i8yU&l%+Cp&>}pOV~(=3#%*kF!skxEXFjoye+V^HDm><EU!pQgSZpQa2meL&Jn<eCUYPyG!p%zAzQhrqY@TRkkFM16P(VqP*>(wf&#oJ|F5w;kb>MbZBvRS|B0}fdTjMb$}Uo?+w3`h(ymXWM6Y4>Lq86(U0<*cz8sSJDVb#PV87j$&R{@wGU3cf^?LkZB8u3KWP-a7%wkyNce1Z#V)%r5Sify_OX95CdqzqU=amIVErXz*SC-SU8ofnPeawr{2=ym!?bZ!UVm1BE?wEvDfs1VWI4jceNPy67@1C-SXgD5AW9g8=OI|CIIQr<`9$mU3aygVOlt+GBIt2o}cs(y?RdTZwS<y|iO~@;<mr`p94TSX&iL;nV)KqZMtO@r;c&I9CC!scU6q`p~*1y{w99K$*C)2gG9}&e67_OdD2r@m1sX8WB`2Im^9}4}#H&B4=j{3GC2t@W8DN_=Kr$}xIxPa&ZRyJWO9vEq_l>i)<onz6wSmfsX$nqR?<b<KNl*WBxV0k<BFx-~7dDfow#`6}Gy6>@BB6w5lCVFwvTg5+?I$GHrjTWKwo+B2^hK$DFwZYc;M2fD`tFZ2IBa`l-M18;3?yzlcVk_^RT}3hIWu)o0l$qR4?5-dLH0Nep$Ezi@xzB+LRPL9aFoDY~#$$)$@)berg|khX6t2QT%j^M)I$%8qo>4}K<lSU)TWjIHMS{bic*_O3tSoY5;^^_d`Kh`s-A=L1t7>@~662Z{FQ&qC&p7ArVd%j^4qm3VP(?IP*G|ip>a<SzUL3rnayJFKrfi9Jww8u$DcDH+&k+_RhCO>*M{X3ZOT;=^n6#|?dhLd2s@Ge7CpvkK_PPb*NMPRv9px>7QF<Zso3e8ZB(Y5g$_oyV;u*0K<M$cp9ynQNR({rrvS%8wR%Si7lXvKa|1_Sgwxa0XZhQ;jJp9SV0}+OrKg%v(^?BQ=a&uJIXFIe*pmRSYUTX{%4Y|V#f2{KT^J1meWRt*f$%>km&Cq7EsOSgM2=_Y*@0>R*HxQM}mqch~aj1TJdUIL#w5U6cVAo)^sPxnCVy#PU!Lv!=7vO^C2qevuTBB6C3=4Mk@b&p7%WiMS*--r(&zH?@>*RKPxGrDH>H2D^)|c{@B;XDgm-5U@%nFh4^7$34fp0%VXIr_`R`<XR+k0LgnrfZmx{+8cBIi^yhe4=!KUu!5_iBgVKKRG%;MzU>=4HmgI;7MtI_;wVYPnz#y~*cLkc8DcS*hKrdu*7t4-bD;tSr^T8?#e1vE9wiQ%S{?yEt_Bwdmu-`10*I-LrQXH%A9-j?(SpmfbpJb7slm(en8TIkWA~o*sF)RguoMBtLd|s@v$z+=Eh(Y98*NyHY$etR}U%UT(?n7htyZ+(a8uYW;U$oNLOJc=*QYNQ~<obI~Ge)(+1(&5Y4+6C&J)9};D(@o^u9!7Qh0t7WBEoyX!h<HXIw+`JRDh~<=L>7nQC(0d5B<`3A4-d*t<o}<!$_iM^-pkBND8`+N!u1R{R3qDb7_CueTDnYsy10GzY#VyRV<vVn+ST1JEKxkY{`ai?*znK(Y2-W_9_YM`AVxs)OLob&1dM$jRr}`Qe(27qUVr%5Z3K+zLfnVAnJRdB4G13a2w;sNA<6Ql5KGHYqGCJ7o2dx~7Mc%wB?>G8QJZ7=DGu3WRH;Aje^j#fT{yJ!+^4k&{ejNFr{^5>{TGKm!<)RkclX~gNESjC{GvW_OMkz&1?8XoL+Ob>D-lr^#8}V`_4w%=~t5bS;#=^x8O%7FJXB8+I#P@@NUzL%*^v%>k_&A<5gvIyc{+vh#{_^GNlhX1&kzXaR4UDfCm7;Y>?atLqVCCVH+)NJ<uVl)>22vz!dU?`3#1N)$$+UxAJ&}{#+Of<;7g%_~QB}(n@v}zdnu|yI#ilC)d%oFj69;=VyI%NiL=c$ysTnC=^Jc7ovaj=s;E!$?q_L>P<WtIcCZ~Yj`qoLjrB}-VQEI&UmjvRJROS{cDH3*)>{{HmMQZynzpvc<DZEJ{-x;AuIDg#>YFpj*F_^_j>)8*#h_hp61e4CITmP7cTnwa?<;8>B)rhTId3~P$jSGcEv8SNMa=Y2T7!wdKj=C*Kc}>x`!kUmzEV`$`(wLM2JziH41vB<DdW}42+w6^wZm|r^=Br$3q^AsDpvU44DIg^^JFqWb*E$*y64i6Qnq9D58>y}#??34cd@5#HOGcz-$}4C{j26vVBDIJ08=|3DVVGx+LKI1kxbf(+_1XG*?F$<(c|Bjh_~OOwt)mCq+CBadHB=SHSlv5?OfgS^xY^rY%VvB>){9ma4c|l<slWuIwWjQ~^;7(IEZb4np=|B`129<&%^5FxJTwWcsl~{z^!;PJNP49p7bVqKoL|)8KNaf}oW+{}-RNnh$s6w1wi}Rb-c!!Bs@IjfOTv_i#X_L4bZaQGzY7G_`>moU?IS(?vv^qMpD`g(@!@5xSKr7rQmmJQRrXY{q2ba&yb5=gJ#n~bwtVwLR4f%(^4bx<l4ev^T=I>sy(TJJva;;mD%Gr|J%Q`Kmcl}=ljA=@Fy89I8;q>-n|`;ye&hexq;X+(OVxW(+CCmov1s3LZ0vBJIa~ykZKXx}b|d$^lbUlbkzEc~C6gnQk0`(T0;om#_H`uaG~%p$h2IR$NDGw~_50{ztyhK1Q~r}u{o8U?>JSc7al4)#uDFB~ab3QEg{G^(Sbo73p)BAe-^$nE2Ey@&=aSP#-6o^?!!m^CSOh^Dqe~J?6j_o`IBznMQ6OVR$f8mH=GC`<gC!nM<{zZyyeM@AOv)7%uD;V(r~%dwO`o&m^@mQ~cC^oHzmBgb+!qQ@9jpBJzU<=K9wl+R?c(EaC6q|9&2<vVAzH&0bEXh0AS2%T?B8Z^v%l#YJ`tvHPl#7KQZfYM8SaKs5LhAR($Z-aWAAyHYp&ER`m}a7NYn;<QtQ$^Da60~o2x8or(f^2XxO%yDDGqBlX>)b<O3lB(aYOD>y?|IZ0Te>RXa|t_uu3SC<r%;*ge`;BIp`$JOE5I`t!um5t<khof+*RO*|s##CKcMF0lUb2+gJieR77ft}M&-kL{E0?}(Fy{0;NdY(7<NlYjV>e5#B-fxOtruf*IT1u9j$+W>IhfIq2RuA+TFD+uzviL!4x-rFMo<T*X5;T+p)WPyWEP#SqPD+)k`$pD4|M|nL|eGd29QBtwhBvRiXQl2O_sv3b_5GS%vu=D&RW_Eh*8BPtWe488PS1pZ<#iX;)@lkG|+#YW!%Bcc2t=<s4naTiF&B@^;b29(#@2BZar_1-woycU=y_GB{7Jj<{O1bgWRZ_2TIP}Zs$XS6TD6C4ex}i+r@1?lcMYGh?&Ms%$ncrz!vrA>H>?dPIY{%gW9$iFfP0Kf<f*M9M>fU;`^|$r<gH)0=@-VRzzK%RLk*W<gdm_HY@MQf@<muSFMI~_p21KM7+~%+U&MQ^G(|kge2&!JddrCq8`8AUU1VfZO!lqR?7oTUeDe-vE))CU*c%68<IXcS`LtvpHB<Vi*9wF*r66{xxz<t(=#|t-vqk@~?L*$t=vsUd0Kuw}}fH{+-QL<o|Y5C_Yar(wNQfk3UN!xE9%^3|PUZ#zf4g1JyHsI8;FB#De(c2F8KSe`y<4=NY!r(2D)yWSDB1yqHc7?)ub5hWSA_M&WWFQgZjj0zoyGSiWjyWe^W=Gu_obUD@SI$7#Et-y$SyCnA<qgGZm&z9wXq+qBSlA|vV2yZjBec9~Z+%`Lq#>01p%yv(-Cck~CQ-IMwZ@W$i$zk@USXZxu(UIZ-y?UHCjNjP$KNW4<VUvr=>)zEptr4#(M?G~5{FWb>W~zsv%6WD216ivlE;Ae0&-_o19(_`9R6`yAn3`=LbaNz>jLTgK_cjwrNfhdocE`s{|%H4?+N*JYEPrpFJOp{lr{L~liY)30I-w_vvianhbALMEueH>PYPqh6Ni0g@_`t`Q<b`_VSi9g4Im^2Opyj>OTf<OPq)jF<D~#9l+^%Rk=QClw#%PRT@vXh<|pL#EjP&?&)z9Z#iKhDk_K>qp@?g2^x(uA<}5ZnWznm2S;~UvIM}qxoA==&1i95Pxh=b~GWF?+r4@jLL@wte1V5j%2c*du3RLi<p9Y`)=sQN3i$4uN-F_NaV1k48@DsbiKi3bdZQ!kqb;<ds$)`L{adOTeLS750J6is!l{MwJT7n4=>s_%4t-d`(uGb0LXjq^8#%+O+FD<ioq>s5t?(@S8XHFi&2Ez?uNM3WJ9D8DSK)?OtkQ_xzX8Nkk;GSN7|MVZz&*Og>Pez0JIwUz*Z!s1v0<U>iwmuQZrtW+=FL~#bZ@{St%s@kJSDsodI6+rhCnC^^g;ruyu;vOBJLe?8Fw$ci4OR)R`ie1p$REb?gDr{oX|EPofIdE(S5AlID-g+ydo8ONPH)O1(RgVa)-qM{lvokbQCG#+MxYjfwv9Og^+94{E1*y?_BdS)Pj4`rfx__3<Z+Jkd;(g|`X@7C<t_aiUlX@|c18-kV6>=Ea`aZk*mLr#`rA_{*^wErJd>xsbo4pcmW-;&?iT!f$Ld74Ayv0_OXcwqK3yra^nl5BE~H>eSh%4sRzwPbEP+A!REKAHMs0Q0YdX79Qk&CyLaRo_wZkg)Cpn{6cjvQGVu6&qfC#8fYfei+?nEVC&h6ytt21ywEK?Z`mDf)7U}#R$R5v^k!cG!wM@U8l6D7yT+p&a(h7AI+^WGax{aS9+)dh3sJq;Y)OTP{JzmNrCZ&7_+S(Xq|e;lLb<Odb~JU8h{CwMCP`z9nukgq$)Q->gYnK+SOA|be;a@;K|iv!|ta89=TnKJmS13A5j6T*fQ1_OW3NK`++nw%<ImUP3rG4~idgh{PhwQ!WCutf|9*7M@F<<GHmQY7|w?(7r71`rR?M^+l}E%qtjYB`GY_vD21dG{~q=59mub*<<_R}T5%U{(%~;^rqV2;ao&(|noC6d6NPP8$o^HO>dwvA>OF1{jTgWbO$&`t#1Sb9guspeA=yPhTaYT)z&l2D;9il0FWH$NO`lHHb9Md;u)o(JhwgzvYGloq-`R96B=qn8o2}#GoiiKeR<ZlBs@tW~t>R5{kO;V#Cp;=ibLSE{CJ*BfuahGvlRi1E^^O=0K6J2R;IOh~p+ZX`+N~4YkqKyZ^8MzO+d32xIGH3T}(8!-n5~5C#RdhT&*d*+%YE)Y@XHq&6bX{~+V>j+xe<{xVj{b{L+MCI<x=L^DH67x5uZ;8jb<6_YHJDk>yXd<<XE6Jf9DjkwqK{z0#<f_G}}U~)x(hUXI(gkpiYn2=AXqiC=jh9V>;-2RaaHY2UaPt2cWvD~~*^@b+UR{os5si6;fI$~WPn)53t_^F%6e+I5)?)q{F+Inee7cBR!9;b5ZP8=u5e7hW#lAWCNiSf>2Ke?URIthLXgb`KOhsbHuRy69$gLmt|0_R2GSFZA1U&-$j`!`!Z6vK3=qEcoVrhSn+*$->sy6WFK{XfH8>?uchYs?X8B{7OwxvO@;O|U0J0<fL8I5rHg#F+IyV~s_R*Tz<tN{S=apC>Hy*Y7gnLHp<%LK<XGDeuTT6A~q7IT8p9^cM#bKuh5&4%=+&>5-1(LK~fLaFsLi6pg#1rn6hV?YRLdursRk9}k;hDY3iAsj}SRmO|*I>!w2}Q?C4;BawHN+U6HSkvo+c0TSh<g-d3|t}9C}yni{}fbM_@RFyMV5%8(0l=BB*6j%`oF6bnCgz2;?>L+YP0y4*dzZ%(_=ev4ZpswiLu%*=-_Ne2&Cpp#i4#wlJAupmXu};1C@pYb+?}|b8nQP&eldNZ>XN*x8XeofqsA4{>Om63sl2L*5TqN`G>gr^?R<>jo*$}&SNU~b4bGix^Xg!!G`-;a{g|Tl%se1i-;tb>JE?BO}#g1flU4{Jh#I}a3TT2VX8LD2GojCdciS3>?s;e1fGpD>Vcuhi@xqUKGf6qMStlqFLrT>nnC2v3Wdaxg#eA+j4FZZm-tfOlj1(k_ZyqNYqd(mHJV`IPSY9RhOoOi37J|BrMh8(7VoxwNB_gw!XmW1mX6?f2_D7x3gK#KPO)>w||X$u62)?_e|3rIsnrv$VM&YBjEF?9a`3xS+d<|sthZT2t2K6XHEc3TZtrVwK$$c)^4r$;CVa^kKI`<&@hKo>m)UHP}&QkEyW8H=7U1n8D`vIb<4#3Mi-E~1{vufv-oJwr*SaHQt6CRhZ~I^hC=)`0vY)GXtY?S)_!bkPeXiY`EVWIz^p?xT$mOe=LK1^@<oS=Rt%C-@*@)Rr#i?fEvrn7BS24hEtO7*37Yz~?xbf4qDH_~ByLWoJkFJ074u*giVHb~5|Oq%wMP3i?!|@j55s1l2ISzVPheC0Qlg?P0m&wBEJW=dd^zm?&NZ4VTC0D{JbC42!18yFAwl>DgM8nVrOfbO;|_-}=5;m$`TiAsR>CoIuLF-jCLI#%{@82B1{;Ium7hevIqd?y2;Cd~)-LwbBee|Mh=X=8m(VRLh!YCLrOie%;<|E{YhetDf}^^i?V?$Ocep+P`!fGN#@2-I3dv6dC)(ogYC{sm2elKYtM0Ze8#9&%TnW_6lq(XyuU}e$o=vYdQ$r!09vmg;uU6hHI#v;I^EUjhmY7z&C@wXT~P_8+NF`ATplJ{%+a@RU0_gcz@>Wgf_+-vn(9VAFFsp7Cb)6o=lM&&KE{^$dTWQQ_o_LwZl@n=WI0mN)R!XA`<%;$GqQUYLoLG+Df;bRb}?woE!h_iT)smUN5+yq{WnXY8rJ8bPy2W0LhfJ_weT0QW1$9>WOCKYfl4bEZ)pd7%5YA013HnjbglqQR7>xeFK@o$BP^Si25?#?ff^adJtB&t(E?=yIR<fO~*MoQd4(%KNi6jDPgg_llw7Wels*`D?2m5$H{L`Dt<7s^B$;k2JHl@1bjYnR|IA(oen3yM62&7FI)G6@-w%8%*#yuKv;*j_Hb>Etr~o{Orx;1h-bqpL{!L@1x0;K<^VO$XOv3%kkXC2>s$JJcFbVsgjD(#cbJfp1C802vPu@<0NVd`;-du=6Su^%k8`dhP9qh@W9J@&1h;AB8>8gzDx=*9fBt4fHJ%^NB!GN4oMy2BYdQu^S)%?xfPjIg%^J2-ue-{Kknfx~Jd)KZx*wefGI=AW=aX=Bb6cfp9b!a*T|2Zv&X8~BHJ#$8SGNyRI4!azYmsWNjh#d!QWR$W`LP3`Zlig6XG|fuj+ygfH1NfbwMNMzPHuzWaEabAp#UU<dUjcM1Zox=jjB&w+^4F)Cv&G6B)4Wb!z00zEzhN%_y^T+xF0ySsTmw;I+i7ZoeF^-gjh6JV#u$^Jw<<Wl#HBAcp9WwP}-s`l-$yQot>AqF}BfIP9tsqO6=j~&Tc){PC~*$TEJ9H1|qS9lU#-A*eO%Ac+Y$Q^wa~h;rZCDzPgn}ia9hz8hctfKgM_0&InqU_LbGm$G;=0itJ!9)A$6n&Mu5ZJRUE!L3*fHfP%6&=G=HS`_nxwSR5+Al-<9ZPXeK|&0bDPUwK-1r|t5Le#=w5m1!9m`kM_s@13Xi>Z|U4rFUT8<LqxV54MDN)hl0R0k>pVs58Ho-%>fYE>>IuPQ&>h&XY<E1G{|Y-bdb>QGTOKKz1j8+se|w|2&inOmJDf6iOFFTRSl*UjD5737At+7uMQ_zWPG5%*k-F$jgj9pC1+;76c$AOZcZYU0+8sJNN2`bQ}m_=XWY^8liJrQnE}}PKQR`LWm<#Y2rk!9($zb&WWk;Udc$kyX5ee&q2Kxd6{OowdD*amctd-b`Dq|exY6BPNZ*RXVW2w0C(q5I|`heqQ_Lx94?9iQ5ffxd8B^o*QQ38#uqxH_}%n=IELvu9IQl_q-(;FGZS~PmFcQ$mpDof6_xY;-MKABVu$T|!}!{LpxSot0>f6>H$b}SLM>B!2ofS1vWf0NB}wrt(j(xxJQq8-b0a5O>eN$Ie?2AqjOmQQOW8IsFdh67?20<7eUNdjqn7x<L?&4<QtOCVm6UL3<5JFO03C++@}dK)RABQV`t}W?Op<}Ly@}b@9bgNUrmmq9>(4E8PC5#;b&P`1<8(S9n^rE`GUprQ2E4HQy8zVbv1#hO|GD9QSf1f?-$7z544=`3P_&m6x6he-8bI^g@%T&s^lP9<*MooQPx~Qi1Gz|BX2qAYKoc(il?ozgQ}RpGi&sucS=tA6hW|1=yOVkNj*&SN_d1Q&&JZ2zp1+JHj>V;Ozt|?+*Xdf!=}yW*KR_&E(w!JOTIs&rmVXiNnLc_8vk0zPW97F|hT37QL-&{2*^pC!_<~E6Eb90#n(u&#2#I)MV1Cl3o#Rywv#V)4@E6%VK76ZY27LL_w*xSz7Y5qbVc=my*MNuo6V%5xU<}$SmXOknRBDEz#w(&xVqu9O8SB&()%a7U!Q5jkJY1xgChDIfNj(fICFcyIZ%+rfm9WM&dH<}ItaOoyRZ6j`mh5vPCea7YWMu+&$&{-DF;QL<nRVb`h0KHFLt}um8ZE%$@#V7>kVc1`QqqQg710Sa4}^l2s&WgF8ipYe_O{M^Nk_q$NP6M`Uz~0TTU1rM2SuF4wxc~v5)x-?{cAbr>wscStwl%SOk(04W$7hWXPVdnf!!3B3kS+t(eg{22SJmnwLTlnC5_w%)$%V>n9@lOx+=dFZ;8HW%G6Pv0@xL(?MU>i%D+IJ!NPM%b+hL}1GJH|bOj;SL&|JViTzmh?CZ@LQwsm9%DbS7mDEf;rDaL-O$$JT=28xgV-Dj`@5YM3t8AWD3N8oNn8`n%LsTs$4mCIPAo^*lHaLozpz(d_+!;rEmp?$3NuLoig<NVKv|`|aknzOo;y6#v0{!=KD3q{E8D{d63z8Q(y%%pac~}?ev_+P&GLh86KyxLit`#LlS`u&rePPumY}Bx{M=OVDcU_Az#jQb}w}t=ldpW;Ms3RS~xXxg&coU@EK1`NRhZyFs=s+Sr!n+K?hCW#))66~AgwRX=%a*o`<Ow-L2U5yc?#1#cH<CI_y=eKo94#?u@zv<VYja?baTozbrkF@E-U5(zWWfq-E2NX;4=tW7m6qQ>q##(dR3_`+Fu#!Z*-#TmG{DN0--#nPyY}I&9jp=VA-VeFF#RRV!QPj=E7nwUQ7H5g9O$3$bg}h-DCUi&DH8>bmz~M2m)-@sa26-yf(3c-L_<h&uFK_+W=}!b6~%>~%B!+FSxbcY9gj6_NnUKq3R7hna^IBuhf1T=I9!dlS?(ShOkc1Z(a1!yua<vFA~DvsMd2Rpt0W}YFJvE5S0IISe5PzGaR|m0l5*NsalA3frTNh55V?=ScP2;o1fY>*Q-DIG2G^vHK?*cX25qG}lgtZ_mb_<_!pPDRqdQ5$4LFT^WWz|e5?ybWTGG-8Qa0Ezh<<X)$c%~vs(G@fF-5Y-pA2|AXrPihMniD?LrcN9BoB*rd(j~2NGAm#d^b@R<4jDH(9OXF%mE(44xt_dw~((TZ(QEKt^!u+GSGW~%QU2k?#OcETOwB{VKhplmPAqn^@>BL5EZN(2B+L{S;AUPQxAA)_IlCtPZCRx(hF^pcKdP2u0~XcJeT!hr13L$5~D3-atbRuT&VXaZ~ykygLVYjl|9l@WQLLS&2nX2+my?{0h2IB9SI+)x4t>^G>H{MvKw~GU-Xz$MPRyWU55Qj@`@C<P*XgG&95ex0#EW}2&dEiPPjlnO$rv)RkFxX`}%wRwS}AkruR2{f&qaZh}-az4k7F+XBr!&lfJ^ll7YW5m})w`0u>K%Mcw10@0(To^C8-M_=moKTo>6&(6uWcf+{gmJ-?j~FE5dJ!plNF*HBWQjFKl|{F`?8eiBCs=PXN09X?5?uPuePrV2~nn4m1PLM0@MnxJv+361oco{Vp%G$K>mwVtxsTjig|bXXJ8T}$k?tV&*$l&jUgDKi<bw-=RUao7d_aUSizWjS+%1gi3jP7acs4W-%S)j6F^ftMD+Zu+s1JhtSu10&Hmw&mdOj0Ups7x{IvU_@%Qv#0=|xlX%i6L*eSZI=1F#whO<jgoJKNMGl)5^fi`6Uo~pmqp3Ngp)KaH-*e$vYuJdqMdWmwBqh>uF=~#<Vw10JStx|WTCa;Udn2-w8TdFs-xsGLc@!X#~|!oNP!{?tKBX?n9DgwXzN`qpDjJ9E=mIp8u&dn5|{NAfH7n5ka%?_{~sIE*8N)IS@nG?k~&qZnS>&n)*T#SFm!=Zki$^UvM6sgGTAoB^r-r=yv@0vXIZ&>&i?uzAY*DBA2N9`^#v%m7~t@#an&gql2H(4>e^RZ_DK%%O&ZpjtB_vAhN)j{gOWvR&Mx0NZC9sbBYfvt44s9SLJI1QX9neo4AOKdCHq&-N1Pj>+G-!wvR}(EUK4jB%5E>@)eZtR#OJJ(^Aaws$G!o=KPi(7kUZHGxP_LDC;qCVmd`?EB(i;;gfou683Wcq3^uX`1E*zj1k+Vfz6vYra3~AKP1q7?Ut3beT{N5s;8UpiW#5i3Gv=|DMHbtpN7%7=d&^eY*bJA*popT&@6}~w$HuxMfkN@BbPSIHC<MhubfmffjYt6Mprg%CXT+)+3tkKB3P41*+;&WmBW>7Y%bYB8&w_#1bbJzIro>ISu;-WQr!&7&5h?8}tdTt-6fj0(c?hsF%Qj;V0RV0Z1INa)XyPPGT^1&G_9*=%nHGUHut;516iqAi`oI@e44?J3h{q~i%Qd?-PT|V7*gjcavCQE9H1`)7C7%42wKWI<YK9v?hp??Mz>@^4?On(oM!oY}#aX^~t^r_`yI(|E+YLJ{#d+&zGeipHLQ7VYh6}5?uZ@vr()##Gu7DVHYPQ<_{<^>ZSAHSZP*vt9rsiuIx<__#Lu>*>FFCCu_=Uxi_Ob?KBbaT{kS8UIL#|9f`z*|yh4>~$SJ$h_D1~}UG@6-=nkOmzzKhfbE(0xh;9Hr9B+}S=@U}Ifa>+=)iI1|bWBc=ICYmtHEyJ8XkF@+rqsUxn@^BKkH$^)u0QJV~jO;#h_h(-+!EP2uavv1+heIW!8#SUs(;<Jkr`eiUySsrWA^nGp@AS}e`xK~8Yldh%_K*9pDE)HT&|GxVUmJX>gw>}bfI{B7{j@>%Lo7VK@VFvTsd@IAl|#OAqaAL#)a3%&t8U|ZH~zJzg)4p;jfv-2uzva?j)i4>4&=%lL7OV!JK2fm*dlk&%3M1>Tv)DMCp5XSme@mkIVXg~>193_Rfn`%>|iU)0ygqxC9i8blLS$5jPc4-+0){>GuGT_=k$T(IlimL|3e=5F{d@m9PQ$|A{vJH!{JK{F0Pz5Q0X_nZTveSV>_o-9I4wqe09i)F4JP?-^W=%Pb!KoKT_FVK-qiCUW&3Duz(|Rr46<Ddp<)d@<5iFu2ni$XG;gFXYqI)-a=14E8Wav^j7u;ln=cfd4{nsl=SHt0~#9S#kfbLWs~OxeQ-t~h-h`eOL&5sl$Jx0Ty5NiZ3*)YpKYYQD!(AE>H~Y{4-{C>7TJcysYLLlD-?i=%sXn={<H*asjO1^x#a0GD7PX;3DGa?U>k<9Tpg<uA4UcEGi#=T>kn60p3A*i>xl;FYQkxe_bfy?J)6mrSk0ZpL^SQgm8dE<t}~phjc_z5tCDapi-J>R%`fv|T9;b*P<aNPD_l2#?#f65)24iVl$0OA>cn=vQ0d816~$X^G3}hMoUDu_l*;obl6Fg|E@d%c#p~+Sj_g|})r?dDiqL(cnM#p^*)r=koC(egvhdGpp#bX9_79rC@*jBYB=v41Lho$lhXx7!%6-QS38|&zh^Ae;U_*M^>!*Mi1`%p?L36t%Syu;rB$3Zv+%st^ERkw4cUif~cayqYG5;WEUW5{73pkb~Ip0(gU0&<@>V1*KC(8Bk>Wh8s!e!M^F*fHj)RA4Qc=n;)iTvA**}DnG#EUQLO5gp}J>N*P?7wQgFx*4EEdVA#GdsOD1Y9aX;r}SJ4uVVWdh1@m<X>D+%#Kv;YW*N_V%d(X2V>{RS43=#OjrR+ip*07psP1W;%fQrS!}R5JB~<&VT#jJ|9g#6eCz^Kx(V`5_Li;J6#|E;uiRI>XDy2e_)>7ZUf1ME#TZVzq(9o90c~HHbhyM83el`yEW~{P5v11fMj(~_CY_+BGkM<ZyQ%z;kdj4KzxK#X*9y?Gi0TDahDa;Giqphqr_-URl!l%fE>l|=#nm=nh^)&nV8V119K&J>UHcO%^H}MOM@-R&{lFnEB&#%K=ELbD6><nC>Rxa!xXtLC1Ei7J?`d&xj;dC}%6k+1vVm;h<i3-Jy*mnNbnImFyJnZqscM0nSq)j`A~<nr0Q+h{!@qi0bYH@Pdh@GtNNP>H&y8f`mto@-AVO8|+<ef6nz^i|mq@JExp$si`;HE%E9JL^t+6Wy!|MAo7!g3%I^Cj1{mJQ9+jEJd3$IJvuGmJNss-je@(PVBhy<2;%;-r8pdjTMMO&GNrBk&#d2`N`9+?KheXf2i!*Z2aSO0w5dAeaDdtxmzaSP(;utDyzTt1QT59_BwAz0_!HK+umNbNAiWO=N&+7}jp<Ap<5Z>=#V4krBa%j{*nQ`S->JB?#5GqY*YxfefvWWsaucg`POReq`}-1pVc%KEbW=5)C|Y5EOc)?bcvMPR0+5=H_sM3v~ToUcHq)R(t!OCOTl#D4+>E0~UZdRo;u^DxvwJuAD3Kmt=uMG`<?a}o&U7!u*CTm8%LCU0Gak{V^s1SD)r0a5Ba(eU7CYf3vY@urREt2H(D|8u|h+<@|Nhj`h?;U+S2dI|biymu4jc|ST@k;+<jXL-gHNw2xnT?wK;m*N_S`GIHKe1o$j5_M@?8x7lxh++wmDRY3$0<NG<y8Dl-jMOmWg>7mhmWL}ORDnG*gV;{Z_HQe*04xhhQ(q$UD9##0Jr}Ve1i&;23PQg{UUvs#s9xNmcj!{YgK)6ppu}$tGbTVO81F>o3GS>eUdx6ePryjTISQ9o6Ci0z{FRX=i3};62?TY?4;TGsM%S`m!G<Z%M+2)yO6ZC;g}cWad7KCX?PsPLmA4mc)is^{MP+(u6U3r`f15T^-t_m%AzceENh?B0sbPMyaKQ;mPNkz`tS-_wZy$XORz)H^+@6@}ic=XBE=7#75?ps70eW7K)7JeOxsiC^P>{<_zEC2;(Nh&q%zi~AR=<(GWrwp`YLiQ@D5b+KWLIb>iB3KT+F(hKsBSHjjT3EJv+HFIEn#MZyAy8%|AHljSOmX35lf)G9Evl=34w>hM%JxKm@nyoHP(ZZ@><uwcsXHO?R5wZitlt`{I(ew3`PzkC?!i>)anqnHUSS|ihwAt>yXReFln$ZN5Hs2Vb#;DE=pJG$t7ukTZ=MroirQJ;}Qz%F)|yHh9_y1g@{cOrAb0ar1rqvh;2Z+KZB0s3CKb<+OS`^bBIF;EATIoXiQ*kyP@DZ<{>axL@^njnW&gjrHLaHBF4ZLo^e<um<9-q^2PXs;7>$_0j33fLXkq{HInkUn%1mCCLI|ek=STkVxuKo(#8!1%9eZKYha^ofc3(q5Ro>+8)^~LS>U_^fzw&EwLn0WN@6P10WstUB-L~qoMqcgFrw`c{~^&sCNfl;#J4)a5-d8(zJNrXEI(Lb6q<#H7P7St<ff44633?x68@KUNQ|bH%&JI~KJ>cK+)PN|3=L(+rwAGA(YqwMG{jZQmp8g%l;LNaaZL|O5)}NVXusHOR+0}(K#$pp&CI&T(N?^ynbGIMTbqc57Q7~J0Pz%fST)t!s5A3utbfEOBSElQ5l~%hb0Af?UN}1d$;W5g;a<>7jKuSs=@z@-%7J4pVtLME){InYCRkMsF-z1XF$%K~IH^qb9AvsRF}Z5nzz!#UAz4TXx+;h=|7MIEVl^nH0OpAy;7#Rz<vhg?gS8X02Xhy0+dAVI`rlq8#JU7ZND9m(0v3zrmVjnmeEMvV97Q@}wIy*Og(!e{F3|XHin1zCk#cLO!xP;E3BcPYfI`HNtW`*R7<Z)1!zV$95iv(hSu7cX+h+=%5z2#bn%C2)C26L#A!3hhf@m2y`8G8?Y!e4KM>PIr{mpa&<B=Ha{JQ{wv8dW?7N;wEoUq)&(@8^pL7xHR7m7p7|1J4Cw&LI?+di=sXPZ5p%%w0`*H%kW&WRE!5I)a^*Y6yL(UJKU%B5&C1Tm?sKNg!OH;p2ho3;;0r%CBeVuxC~NQo9lTS3X_h!j_#lpT>zNz3TtP)Z%Z7IT~uj$XM^RqJBNne@V}EV3Y{bh5kFPNHgl(|OSs$|Lof{lb_kBZa(Gllzf4Znbn|-+@#3vD`_vicp<`mDFsHa{MF3C3nun7t2LpoISbMwXKBIuop1?GAnX?IRJOSo?Ft^?(Ml0nsL6gj#n%ASW<2v;g2WXJF#rd!s57ev1b1x53DJ;um^(hPLlv@XdytowxIQ9<vO@L<zA+QZ$54L81`nW{HnImmj8qtKM<GCe!SOvrsC|>rDw4h+7^7JE`*q};M8+RLerY&=3=hJa&zr1Sau9tsaggwEvbLU>ACBi_@|2#MWbQ&3RwoAVd2(lA3Xsya!#ag2P(u4bSu^tyfuq(<H76HHjUk`qzJ9nL}5zqeg$f2p%}a}g`hDK3j8W8l=3so_WGn^oQ9QC&J-;>&Q0a#V<TzlojJH55rXr(=1}U?9SZ)4cxCp2VuB%UYIZ>WZZb?L8tpe(*)Z*h2)l0WXAe@p!}AD~%Rez%C;PxR<6j#e%QoSNiLE{>Ggq*CMjihGx(nSAOLei*Z>;FH40jsc=V^g0v3b2LMWTj@9f$I!M3U_uk<4!!f|Vn#7<2si&vV>j?7o#FA#C=T8rF&@od7w3y@h#JRU?rMyfKma81Y;lBj;p{wN?ML|H)#6|3yyG@0fRwYvG-`g7CfGI*K4tF#I(lyz}gbuZD{8Q}k2vSPe`6RT-eEy!c8zdIin?8zZj+O*m~@3*%J5`B$+~`dk(@73D4GsuUwqNN|<EJ2nAZknVg<M2}@qH$Sd+z0SNlzmVNxq^8#X5(2lS@GP=ihOu}B>#{E6dswg@|N0*;>LOW);cNEI@dJqveeiP`;UcLvZ7c0^wL%4rLODoB6&nFoe<V!mtIH}FeBpKZJ5q+a{l<&V*rmZKN3g21jmsNpO4Yo=gTmM76(u>xrX%tfp*@`1N0E;oMR62K2ExGTz~boob?Uuut1R%*k|>jg`sMZ)s<v*&?uI=r;yZvA+jnpVTZv1u8z~<4YDRYD3Q5dklm^*x>Ivb&L#R}Eh1Xs7o-ZvYZAr8c(+*YnF;jK5X(I;L%5(NBbwx4c8cA_c-lbw}PB}7fa#7ftoYh!KW|4L}ih#s*lP8oWp7Qg66v6)kObP}sNH1`!fS<-fz&Jvk00Ny@hs2ghf-nyRFzJeQKZ7!xGbQF(6MaF>j`$qdmAEiTTLO&Mp<#u=zb&;6fJL0xFz_%>ggs4L4P=Ph5lVzTz}K85Ar2)QEykw8>8~_^rp||$!cZ!6EXDu9`BJ7N94pfP!p6p|ghdW!3pU_LwjMdB9U<@VN6Lt-cL?w_0ZsyA#dd;lg$~CN)^dFj((Ev$pl1Qj*N}nO5-gkyMezW^lF3n#qcU7QtW=nH5JqsI=t}B<C*|unK4FF>I@mDWI2_<(=c~w5fmj6Y0E}K7`fzk|K15Dnft^r?(;ApyZy~2eQ;Cp0_5w_BNf%&_V@E~;@%c-gy<{FsFz3Llpe(@;qwV)Khita2B&I|IZ)*kn>whxH-hqu$fzaQwv&}k}j*V0vIhTr{1#el(zJHGDUzwAhLrhc7jJNC|v!z(yr96S3EJi-*wdMc(ndRb6xrR%EgJ+~Iv+@i2!fAS$>7>9{=4D}n%64T&3V@xDqZ9K^XF6e{i}!I<D>S}IRsA?>n1xX9eH^upUBPL`WU@?NMaTf?#@QT6N@eA(NhEt@UxE{azdn&wb&96#g%Iyk7n{teKO4_0m!B*-j-&F&AYoY<L6TyTav~<Gn;oqo^i~}d#i&2H0}R;~qGv?vaY-P$a4>QTW^B<su6*u;X(z4@&lbfg>eW|+vdFmLlDH*kgYAVBW=j?$BXsV<srnQN`Ihxo)>QBMeZ#j<nNG-pAm^@f!>2CL3MTXG%$3A(jE?$_?{Dk5r%sv>rFuS6Z)VX`Dj}lCR!_Y1BiBf0Tv)z#npsWd`tC}J9R7k@%KWtI`TdC=*|#-jr`H-cT4i~#;5@2Xt6KAC*dC6AvvKxzpf#jX1V*J`cgJ{+K8|=6osIAqji7?LBi|6<2j^spH#+dhg(2EQPD0>4@DPp2-;kX4l_jdy?I{MAcIT1)RI(JNO&v3QG!VBAgdhCQFlR8ikd!o>8t2+4pc$iST$nHwLzwv^5yGPB<j=Q-`}$F-QN{Uj3SCV+AS3c)`d>;7eH}4A-AVaElEG>pd$zyOKq^nAM{SfJXr6n@ZM7O2&>YP@vlYutRK^XB{JI}%c=6-YJin<c$$Kk@<VjZVj#pes0QWaZp~MBP{rb+688x3(R)SQn(r%Gr^_&{MRC2v{h&ISaAve{A>m2A7U<2G$cAe)b#r7fV2TLgt*Er93!I#g-L79qnpy(=+Dty$nbj^gk!fVvN&xEss!-P6L!`z{V`Vn$lRHR25>V+$KJFdL9$ti~{K+F^&>y4qsP9yrk5m}rkw|y6{Z!N6somW?~5ykP$W|C6qDNcu@E1SN^8);FXLhqM}{n!6(8sHV{*1!JSlw4hr1F^?RuuvD?PCnaW6iG)|6`x5r?h}1Q+qC8t{5Rmgv-zi>8qU(DmYE<lt<J*!KFZ)>^NvHUaWf&W`?ss|1x-;I`vqu&Ye<zdE!!gJ_EwU6=XZTi$d6Tt206n_v}#(H@-J(sMGb%OeP1t`)?s<_>>FG~aehUKE~Bd~S*pLz%+a7#X-tBgE!lPb*gaXrQ_pR}Bp;CxTCj9U^&R_l6b1%g(7@DC`O7?vC4!DjW+Eo=lH+`Yxv<>Kz`428!hYwRBzS<3;K3kc<xuVmmJ9}rd`R^LmI9^))8=Y?elho~V_smZr*9lj9eZuFPH%%66Fn_Z_>#>SU7^f=<)?(EN}v5}x{1LJRdI_B{M_@}^euO=R*lc;v7-d;hIKZLb}4>OI?Xw#?8V`N9>InnmcK1f87#?tjI$vim}BkK*Ef~qH&kkBnW09YWS?t0n&yyM&8zEqg$?U$+8^PyQDW}w?lx>pJ!KPefms8n0O|2=PLvrXa^pxW$k4vFVcACUj6i)O<$P5WJdgoEmt$&)>;kStb{f3S;<7-W3R(;L4Wkpf0Nl<f+29iG%Jqr4#XaHQ$M1%#8Q0`O%+c7H%y}3xh>#^ZyGC-WE#UTxxU`uvTryFDF|a26(~_-XuLuA&{DYHUDAVw3I4|MFA2YG};R&T8Fb44MdMX8aSpqD|Qzu=nGQRG6_M_N-TB<tfdxE`we(D*OF`f)7SQ_MberI`nIPdGK9uRwPiDglLSNcOJWtgi&5#V}`Kd;}uc_34vOb}<tNo#T*G8h5%H$*o#ws`vYYYvpo;y4D7^-_ba0Zk=oD)Dc8IV|@HUdK#JBrRHfwK&05GkZsffG<kMWVotcbBuaJ6?3VmYrLLMC(vb~<b!>lHz<?W_RfxK?v><B2JBp>n0hkSg?HrmO+BgdRO?W#J?>Nx1oxC~X4k>pb7LK<#RICY%IyV)jvqb~tC?S5Vx2k7MW!#m9|j7xuAcD=1LDTnY7(Pj?dFxfuIev(hDnSK3`SIFYF%N|QT%x1GK~IJ2n{XEP|+xlQgS-_IGXmwy#uuYsW>X}Fn?prjjwzYB9b+lx&Z^oWW<JmO~O*FWX}Urop1fPaJXQ23VFfIlcdR=HO&OHDXJ3P!#Bo(h!6@%JgmV=E8v7iAaH@N9G^KbT0HI|I>bMN+Zor2h7(^JXf!ghag4O}-yo)bazA#K$%gtFL-tzo-)+0+$u(0a@Kn}h5iyG9;~@PGiXbmnX6)mn?;>-919fEMNto^wI0PjPj|&kmKvZW81%v>oAA3TGK5$d)3?`t;r$lh^-s>r<_|Y94(-1}tZF<(_a~<7XOx&%(W8VF9T*`y@p%JQm9@xsjAvy9&Qm)}D!M1QF84#ALmc547JkQP)y0QLAMW<0}JCXhLo=5~-J3uRh9dX?dze0JD2!k{((byx;(Bd}42mr?~+K?PG@Dk#-86l^R;IP_E+NNAcUK)FgB+Q!P&&@OpP}d`B#d3*pO#DE}jpZ9U*bqmV$_#|6U1raSfh~5iyj%!PA7u_`7<S~mB4n>CFYl&(->zy!xiY;w#a0yIE=g}zedDws*~0s9Zkz%J!jk}PYC5QO9rg&CSS63g0lY!*CPm8-(OV{VkEjjQe<aXzF^7q+@?wcxwFw|Xg@Atw23I5*h(U3ZNVMv;#a;vmnk3kmKI-6!P{va;%5Q_^^=3Bl+{i;EOotlUyn{w~v#K>(k;97VCUh8BYKP4#w~AmIwAwp7zfDPSjP5S)27UXri?M^S)nPaNqp^qU0Z;}am|2H_za|}5Knvj(K}&rJQ_h*QI9y^k(91jz?mxA#Qcgzm&;4mwQ<*AvaC%J2zW_K{*M{V2tX}9N$Wzm$^Zu#QxM7XbtHpX6`mZLT#L9Rxxj%47*df2#$y;I9bZRYpXrnJ@ZtJmJe;FHG4qP<MaHFqR92u-5aj_HO<Pjsz@8hY%--!;X4CI`Uhy?*i_@*jeMtOQrQ|GZL#+TA@xNa*H9k)SFA!VYy>oqcfIPp_rn1t<O)e^(Fvwa9IKb2i0xhlpeN}w$dPDqR;+<<?FA^?qhWO*Fv!#jg|d{dUu6L^dD$h9V7o!9LO-w*!!|BMzzadVx!qb0=Fh)5i#5VJZhtj)n9gnbvWDkS)F0AZi4-#e`B8MtUQlZ;$hZ7<dM1MY9k@WB06`JO~DNZs|ke0r-$i>Gq-7AuSau>p`kpt#bv^Y+_^b?`LHmXCl50&M}oM@E{Cl>}2<fd}886%oi@n$)_H7@&GuucHE*X<-s#GqP*;&+i<zU2&<>@_qRv)eEV)j3PY@QJQjMX(YB4T23sQ09?@(KqRjwF+o}^6%c%+Zq|rBIJGtEnq?6v{%;~EubbZhH$ENWe%$%`%|YGg%f-$m858}EXHVb?Y$=+XS`BgT$Fk0*EL&@UyCF|RLl9O9hNC<TP>bw=w!1~-F0)40KND1k>Y8~J<zhYwIl7W9u#w>R)AlQVc*aN9X2{kNaWcdtyN!Ph>lk3mh#Uwdy!CGf4)bppRg##@OkXNesOEr}u|uVJcFon5E$5P32s%_P@h?QG-4)sGxY5apZCd5hR5vip!AP(yixsP`>FG_CFMCD(I1|G}K;`pJQN-s%9s)LxzI;`%{>pnKA&cjw!b8j%D=wmyNjS=!QUXSvo5*&;^-D}u&wQ_|G&N1uEx;UUF{OgDsXCtG5Dl5^1*{brD()Q>)+S*iu2HVLr88|`K2?5J*5o%Zj)B{$F|$UJJnO7+KmxtWpl`nu-jWGqS6t^Za4DO-&Wl!S{v{q{_nurvd175zO1kXUBcbplw7kLtTk5Ge+?1exd){dNOxiZm@Y~5-@^l<YY|6+~(>J9nAj_S`;in#y8U72^jed$VwiF$)E^!I=#OGOuiWzVXd0S11SOEbNOhU)Kj#RjL0?EUWquf9U7~c_y2QeEMBSc3c3r(gbTPKkM;A9<=)d)!>V3;szBJ@bX<w~O){vMqF9cb|~;s?06>jKj-qi_adf56%coCdfWm;}%!NSQ<eWS|f$+6k<zme|2aK?TudNF(NUMC^pY3yK7Xxz=Q4zpxlcdm;A;RbTjokb@@V5(zj#E+SrR?tzQ}(rJ<KM73In4%`W-6*p2;syWP}nJr`!s~1OAGPFSMRh6335}-F0YX>i0{zrkNz@03Fo#}}bovtD70+^R@LdsooK$cg%OK_ssV$B1QLVOOPW(+Pwv%%z`H6aeiw(xn}A_y(Qnq8ggNZdnZz720@oqy9zKp|Y`V3oj3N0OODahrPttb{UjBvN2dNW%G~9D*V~-IiiE33zc&D(5K#NFA^#F#s#F^BS-`leEIyP02HF3V*}Dya8;~nh=ISc1Vx|8nYn#y~8fezgTJzonj7gT3=uSfM$aNmV*G17reWKr0|GDqQ#753%~`~RqzVqhw}?g0T59*1bQqjbOW9YS$vU>eVMo}TdkA_<W9-z?>2;ULg^!d{g3Q%REb$Zdh`n4A<Z4w9TueCgZd$3AGZ~6kHwk~5`iM&Kyj!}4Wp4bP?U6qXG_dCf!8C#`G6(Z);NW11&at?73`#x5EXc!7H<I3rx??c=inA;Wki96N(_Gr=89pFBtlF8BT@GYQ3lWmP!H1rNE)XzB6eKT2A(M%`AD5d#EkPD6Gq`bf)WPZ<Izxmt;#;s;zp-PC7mhHtb^VMRc~o{;}Zex)Ilqh5GE>P<R0QEkq|qpbe-Hxh~Vhv46F%YP)VbwN^(ijf9at_PSmeKA_p-%RCT5Q4TcE^P)CDGy4|?Lz=BFg1P2W!<iddYjO!GDux$2Nr%leH`~rleAp8iKkyi}d4fZqOHMZnPU_uEnO<UXyVIsRo85glHpX;&(#HkUSLaebtoR6bQWNX<*Yimn!I$IH))9c-W3?#52OMvFJkt8w86uBXcqs&(J;Z%k7HgcUVHxCpq>D4<$6CizD`G9*xCplVbYXfvywZ93yzbd_);i)2c4tOghV_=04>7y5PvF+`<cO32<d>NitsvOFB^X*hm^KTdJ0YD1wf%2o&i#Q``7kPTh<K{*oM~Ey|?Q_VO*Bq2ZuzV_#Qwf~wOR@Tjyf*6z*>9>fc>am#s49w?E9(LKt({tHdZ0+^XxCoaGZe`uP$YpIQZ+&`bFo=Tm-fd}(&FjLK>f1sTlQs3<AV@fhk}ynt9FJ~iMEHr)PVEmVaXPT_dsAgYySys+~L~``@j~n*YoQeR{ZOKaz~P^%M>MK=$!IJkIwbfVWRbFnN=^I-pcqR<pSemY+4%wvz!%K7m1qcbNCOQW0j$qD;ZK-i5g)EspVN1ev-c$a?nv^IDpb;czm>s(O=ycY0@|}StfNQmEtEh^^*%-q@n#**r|=ueb|@cW~iN^2brvomB?{YwY)i;ocz%Z#|%J+bDrK8%3+%mDK6W=#O!@JMV33UL)5gU05XM3iruUOQiPB?Qym4In*5i`-FL}`0?7rLO7Xi4%_L|gD<-GAM#V_;oRb*e3yCD;Od}V0weoV4Yr0`n94da3sf%-1`OS-rT~PpBg82g2>NA@hLe{YFbj3zOf<^}%szjFr(jl$cCw3#$k&cmfc(j``uW8I-h^&>&XSh8uq1I`DH3DiD2|v}ZC$}Zg*dc$#&U8(?0=<F%f<X|w%C1mEVeQE&sZ}g*$$WkCh(gzEb_aRiSY|MFPsTe^HtsrY|2#P*EJmC(+Ok~5B5+8&Wq;Cu7C{WV#iHDdHF~o^*2`_{mi*?WMjw}cv?C&S+!#Uxv4};Q!dWH4bVLM;n;n0G{q~3>pe=*@DTg1ThK8i%eiI9_pMlzzCI7@%r&#`Sh$MFPCQ{A~(@X(=Rp_`|o~Rs5^uhgOR^+`N%eRxbsxEqqjP{Csxh=2#)0=4;TL$X(cfcokhr>n7Z~yQG(v;SFVq+ZzLK~5r0OeDj$wAklA!lg&qe1*CA=j=Dldo$IS<6A#DONaBb!g;(_?GgQ6*nS{GP<t!kS739T=MX+%Gta)J}B1AjKErsw7Xj7jMLxZUBC`+So<s!QA|(7`XiH&ir&%IG{pH#lZ#UWM}1ira81I`v9*B%zPCe2W;%MAT;uDYWV+B1*&<KB0`6Fgy{%R~27hG!8MgjeaSk)Ehh3kBY)-8&TK~vTHJ?BUVyEoAj<Pdp{Fd#+GT9aHkzM^9CC4G6s)ZyAaTSBHVKA~mS*>NWOon(fo8kAKpOg>Jn+1SxWf=#W<DLOl6~j|rT~4k~{06oL7EACtEG47mq`6Idwq3y*j7<U`gVkkEF765`NYyJ|kKYm)2mka#<rZ~8&jd>nyEm|O+MK~oH@z4JYfndhPHhB-6z$~fgDs2At&ClcXHg5@Ck_chlwtZw*9c3M<Ce(f6D7+n8a;4b3sN?)3u}mGH{oYf{GhSGa0EI893D)uKZ5XfAV9EOTUOq$qIbL*VkxFYtWru1<KW&&Gp{m%duc1!c-cO<Xr_{g%eYY=U`o%cY02^H?#Gks@xh!pm_0y2VmY3GQdRoEFW+{#R-rkz*Mh}!ADbP3ZPGKZKHZwhA?MQCs4)s}2*z<@vuPWMVcPP_kcbIXwI{wv{k?Q5W)cP{0?#GiQ97x>Tjc*)zy32&Vkx|}eq~Eyk|&SK6?+E)Q(BQOv1D4#I2~aj)~{()9ub@$;)b5Wkc)@Re=+66vcT51a2M7Uc?hX?YAEJsk*&}~AL@!AkSCZK%|Nks!!5ZGj6<NF_3rKE<dz4|<!_b2s}|N@8FmJ-=3eB%QtgvtRcqC_C?EP!Mvj0In`pm!ST7`M39&MVY4dcHYA2U>PTJ)+nAeZ5tyZFC<=R`TZb<K;Ts{A6VqC43SDQ^_g!b!A&L+s2yrIqlO;>+jI}SY73!>r_YHHpq-mT!W=}9@tTCkcFR?}3ccoF(Q_*|8*131)6vJxYOf!bC)P}y~?9K2#RK`bby>*t=WgH69&+-NrYYkrqoX+yq~rZnUzsYM*rYJSn~jW<r-QAc2`ydqDfCg)gEPt+?5dgt=(wb*L5Mrn}CdcvT($qs~J_~#7HuIos{;QUgzo7!T?9PQANy-hOZHo_GyGbOwKDzd;qL9Y>|X*05~{`x<=pIOm}=Yz)ebKOZRGz`{uZ>~kS-9oODNRx8qlp2X$uv_XCyPa&^)>b-fSFV3+U2cRcspeN30oYt;oC6D3y{kN=kE1<25bxx6MMB3d@837bgR5D;|EJa~V@z@a4!4<rI6@wnH(%iFoUaXlU)J(t0C1Cgv^*7OIPAfa)s}~M|L@2b2W2W#TILK{*O7IDTbqi+(I!M*2G?ClW0_GMw-$LT@X;ucgp?i~XP!uq!!=T09NUVElTnz+{6f3iMI_1u+*bIa7RC2oX~QdhhV>EjZI(A<0T^38o;g`XdF2lyqmx_UWIV|G3|>qOP5c0h_ZJ>n89It^&>^3TbhSlOcF8YSA1qSsHpk5&MVWhQ$Q1)XS&<OG2I{Ve6&zSmR@}r45$2x{>wWqC1AIy45f4}F<lrxkc!%!A6WcpH4b-L<`&k|j1G319EB33EviX1E1+_T1Ut^B^vm;?>Kb&D50l+C9<?DL?CeH%C)VSuI@K|E0<xMr@ob;FSC?VFPQ)Vn{hnC%Tug=CpoEOD^6L#isbO2P{j;p2i^*#mbhG~}+m4UR+GY$^b<CBt(B}surLn+_CChqm3UTQC^!?7bIE3^(5;5l%E&CKPZwwxl4=rV9L7&Rr(=MVM<0Y<ih;Bm%M6Fu&?4@Pa0>6p2HvQS0O;BWh<gp<entQiuzQ?)(pqhF4=1!UG4&h;jr4zxkVd<C;6+9Pj#(WfnpSy!5#D)W8B&Xbg#E(hN-mYG$A$2NO%zcOOD3UOWg4q^2Wg)=71K@>X;fU`8!4=pdkdt*qKHID%0$%xypAhi^Nc4aI8z#Q6g-Rw7ZM#n>*$jh?dC=07Vnr8xw?>GC$=tp#fwKhDba#gUG(57oEw6Wj5V|1%4)a|w7Rly_KP~_NaP0iUC#cc&oVa4lDmW~st<<}9tTy4da_gy^i<SrK9YtmLt?MmU3YY`d#|9rhmcH3Ci@7cCTp;mm2OgZ@iAFEn=Sz=hP6eT+xJ%9ilOv|P}NsI_Z>kgoLHGt~eRd)b)Rkgle&ZH(#Q>fo>ACLrPSFOl|#RHH8frE4Q+57+K#4od<@#0M;9_!Cr(}#xfK1$m8{ySv*KCi;3*DM~54@|YO@G~vC@-544C*0V!=_6}8XSEHPhsG4Er*KBL7-||0yiaXhWb;<)1f8U;*tDh$XR{0tikg}!`N;s|Q})mD&xmm+#fLoZmPf2r9vDtLO;ajZwij<%xjsBqhnY|PhUevP2+Wk#az`Ch-T$}fE$!{-q7XjRaE{&MV0z1F@JGl;Z3jbu;Q_b)_kaHpl?$ni@$1w5Bt25{*BZ?gHgGi!q<xg@G-JsNmRFB^U$;uZp;Fjk&-KmKjx+|(PheCA?t2I|SJD%G3L-RwRQC7hqLt3+z7Aup>=5g{KCK@PKDMmcN&ka~v>6VmdQj$&t%$uoeG@ZBbU_w3r*9T-Fy8o5gh8M}{inU}h8dtjHt$##!9qFh4H^M3_&K89PkTqNRGFo#pY|INGQSVAV}PC~370zd^{-dp&UQY|>!2+XR>bcbyl`pL)HQVVwPvt*+>%8g^tf;Tc9V=k52>;#87|^-af&s}FCTZUFB#EK55mo`X-?ovnCm@v;G(gG2?nP8WAZY{-3v<mDuIm4^~=2j7KN9IIza$v`^Dk31(5m<CO<bO<fskA1<i#)H0Y7@@Bew<7~eogvi0KNxUpbb_nV$jb9^yzg!+k#&5X%7$?M~T^S5iGBLg(rZq_bCm7fJjh6**t1OAO;;qCV)M^Sdj-rIu&0Of%a$!Eu6PbV?1$D6kA-mYrIW-mz7X)--kA}lpG_W{_DCj_k{nU#Cv4t4S?h3uRj&UQ1Y4iaSAPLGZf5{VBxIu1>KZT;Fv6*N8BH*IB&yE#~`fsY_NZogm8Km>bzdQ5*WML#bd^!6?nK5r)IQb_em5EV=zvld8xAt^y;%_ht;Jdgd6ej(;61Bl1iSfWo#GM%Cmtg?Yx4=QIfZ}kA1G0=<|DyYbkG^G?wv8_8-p@E7rQYxjQ3Pht6>Oi71_YajSm7K-f=9Ko-_2#*tHZUp`%YsKn84uf*k_=4xC6A$e0uCQHJ6e*JijVbi;2^cQJUzZ_*BUnS0^~WB&`*!Ua8mO7=}92a)K=)DeDPXS-*w)@5k*CaXlz{Owz)?xQth6Nt`<e{ct4cH`={UL-ZCrNtcqzoH|geZ$#257+*%_*TXw8hh->;aFklcm>}V;Kq1c<*6cetcrfmRAj^&i6TGS4?;8McNDUOZ@?~|XbBu*Q2Y^93p!7x0GbH9LD`762l^`rIHr`*DK$9G&v5onJsJS|<@A$`cl`t<|}LDm@8?*poDmV%vFh$h_I+RX=O-q0QR^_*4(DU*wpDx42qWQOgh3d06avM$YDhuN17ZXYiXE<|O&bX>{n%`sbyo*cl*rd_ysvgjHPw~Yay3kk=0Gy<UATYLTpI*P`G&SlB%&%B%_j!7mR#g}UcUnefOaNoT&_{=-a8-9uN4NN+DUGed>UL7P9b$sv5!EyS?!m}P`(RLO7e3kq$Uh=WQgz>X(v?#xmnBgch&ud5NlPmoGIC02BDDCt5=KSjITPS@q1{;yk5EH;LCJ1iqzupR7Xbv^8k3wmIo3hRjjGQIIY6dv@!EAcIcYce*Am*8XO%M<o#uZ8lBc}$;^zb@AJ-AN5dRS<Frl|bCH^8~MP+^)RWb9oWCQe4~ZMxmf$5Y9#{qkGD=L(1nyu}~V;a=zuQ%u6ZO|Y1JefpL~^l!|EOBQR)l8QL70y{lDdy(S@4Z(ZQ2sS|Wa=vFL;o?olmXv*ZmO^)mBK&!vbRCAB{C!JDB)P{K00a)eFQXGLj*t1VGp^RTr;}(`+;W&sFjM3qFcaKN6Gj+j1RpzvZwXd|3?_e{@^psjQPL0_rKVdlZ2$&hK<D*-V_pQ9APGLpUj}Ou<jyiiwdC_&Mv4SbkkJ*TRfcXPjBp!Of|M#+M;#crxoBGfC?K5$1O>S(3gV31*f|u+3xQtfsAfG;8xr!cTAmrYGC3vnI2}lLi2yZ9r?+{YQLNy(nw}s0U~+Y)Z}!b(8irABYXr$7GMJtp!jnrT!(*=%?v7J$4+(S)Mo%UGaJp6mPp8-Ji!LQ1mImk`YFbeo<!@YgeH6%^djqHXapbil2>|0u#aG}nzdrr>an&#sxAoRQF~-tIa1Vw4(|5bPFoO2ecZYjNN4M`2=8sc<cg!G$q|Ch@e;Dbo1cPA|A?#=ERU;DMqt4aC&@|xm{0A;R6gJp#5F=-)3=y3KdfvfDP{B7p9Vg+*!M5$giH5zGiEny+9&ACeEF8h5f^h2N$R$Eyih;(~Fb`K_@bmKbzc<Rm^d)r-6Pq*EabC{E?Zj&Ka^q$;ULWMGdocuO5q71$Yl|rDvo=jo_I_XrDo!ba({Xd;cYyyCICj<_esy&n-!@slf&LVW>gE?X)?9w)nL3H6i``dg1)Dgxo1)ko|NQKbGwQ|X#srCdr!TG>_3AWFZ}lFi!a%}*eR{FqOCrg9!^I27&<%s`KTcCH$~Xu2>~t089ACG~O=l{{Ph#W7MX&skQUXjMe3d!u=j}8HEPrAMkIC*fiLh6$b#<_U^-B}eh13fODPR7Br)!$Hss=@uo06w&KE*|eE697KEhfbvlq&VO>WTbwqBP$_I1}S4;47{9Xlas<A<C$3CpDyy!mne@%A#-_^aSc*bHRI=3uC`zLh^tQxT$8A16Y{mUBjcxpJr*n$nCv6+eEysez}92MSUl%ZB8$*cd}GnDXpiMQl=_lUfj+rx;T+)&nNBb==|#LxV7rWxd=(7Q|8fMlK(Nc_v!=+F<$`SZ{(|+AYhG28gNEer&p|OAyFyHRD-4?)pU9_y<X#E*D1BV>)%aHPVmG82?SXH^V|{Dh|{a{<DWhp+{Ub)IPRR^$o%s>cJ_lL2rENbJsXY=V7i^bu}r@9YW5owvIl3*9iEdcxh(cbTuF|noz3gLBh7`QwJ5f&t%rKcq8r2_@apP#&&AF3GKDITl25O$PvG0J0)|S%?YokOwwJ$2T7N#%S9j;fiA~16yatiq9XT&w;}}SUaG=BR!1K4dlxqjX&n6aXrp#fijBli{{d{+sJQrKD##{<U>~5UOTO{(n!#=y5Xd=i<%&4>ktK(ZVf=mxU;mh}7+bCJum2o^S6ka<%E)2C>nSj1Nd8cyjw$lRROI0?lbPp){wJTHTV4LR@DET#Rf4C~n_O9OU{d#tHrix-H%z>6+y6#V0wCLP;*sKnv{n2oHaC9Z1FX_UVe&EXDI2_APQxP{zhA)191RK%^*UQ(rmAhzR#c_NtA3Prz38$vpUmE7L@UT;OX6Qc_u1Mj%98VjEV1CkU@8c?`9G}V>vlR=X=VVyT^-cyh+7q2ZJfj1EX7|s8x%qoatt9et7RNAx+<(FK><P_`uV!EO>VN;&Ln=RoVj2ovT!I-h@a0j9aRvHhX#6p|fbmABPwZ=$#iz4WUpAb8a(Rla8F)K`j{W4&!xcudL2^!<S^^uS<YKHDZ-2Ud2@3%XP5X&U<hoG}9y+c_@s)0R*|3U?+Ba(fgSXq5;UKc}C+U);x{ci65J27OZCDRuddBE{cW`-ntcn7wf_E?GNQ#sN=!oqxX^G*&93BR4vWR<iEg5!HbQ&Qe15|{Z)eu+#F^^oq?R(FzE^s>~G$#h6w$$2l1y_0R;_8sh&c-DBE^NEW>C5wq)iyRC2x&kh>#8wENQn3(d`v8*z?K7x24}9j2_RU0Hro-8`&=`Uu9)W1As>_qh};^DP4s_@u1?hm>_9_Ci-)u{105!aY)4t&?WAU`Cdq(SruvsXe-TfO@VUOonVgDr9S>#QRozv6Ojeet5pr%ot0@O%Yzcrtm{XTQ;IPgnO83lFmPV5Y=^j>Y16{Xk<q60-3`C~FtL`hd3G0oy1!^u1kmHG$nc&<@jt>dfkToJQ@rrTt(`&L6Eb!ohf<>;G)?gy$nNWVv=|tXR1!M{|5s|qhmksY4OyGzGA?S1zQsBsN^+ZL7#s<jpp`1ie(X2_jCO<Um0$vPKo%{p)GmYs)o5NWofx;J|+B5O%_+07~z@u5D0bvEEF_CesBqH$fYU0O`fq@6e;KRy*)tutwAXmVCb=4U~ok!&%wk5x2;xz=K!6eDA%vf<wSUNChaXtHRy6a*z%1r~g)q4mojC#1N3y~_qrFLvF69-9dS5^gp0tHOwL}tW!26!DrdWQBT&!s>Z(B~q?ktzZ$G+|ks=i<fzPa^D#QW7v6vVjGPp`%JsBe3R$XlG{D{zz3xk@IY!X%%X%!kidld`pEEP#0aYQj>|Uq%sru7;Zc`Zb0ik?NAZ`SyO@Itt70-+fo2xVIhm51|P0-4tKDmh2;fcdIx`$E}<K!H>N0Oj*63t2s}Nk59*RMH77yU4rS5Go+(g?)iVqVx*5_@;W%2LvK16*APX7%rz$we$R!b$vgI1q(CPUFtbxdD#Ujxys+V&??JUzkw6~sWJlrvVWxdgH^}K0Dnc(DRW6BE1A02?!ZsHlZg}*|rX1-$1W)N-<B3R!3x}DdgO`_JB_Wyczbw`2;%?82Mb*u643i>h=BkBVER`b!>^qTO2AhBq*o*rDi`+>{~{PV%iQITy;XvA)7#~HwuTk$Qhm_6S+HjH_S-t3&y2Q&rb%I_>?5SSU6%zmFTuE?I9;*PvYi7TLB`r-X$a)~C4{E!yslahHHH0J4t<H+3QF)dQeJpIKwaV)@oS;wt}gFVHExo*Fvd?UyGigU4MFP~bzA04G}*>!8t^7HbGxVA5l6dzlFzFy`D(-Q$HaDs3;xR}&{&{Rw~0=V9%7+lPsHdbnz>P!}U{#-QWo_TutoQ&uu&8zQfB6E}7Y1g`z>O^U@M(bbs!%iuybg~E9bpO)J$uM#dUx}?n@VZ2`G%vSC=i5^Ts4?ushqXO6n&_GtWaO?ENEeB<R!f|#uzt&Xj(YAxva%7PF0#$*l<3vzXKl%-#4{w^Q>~vGv$(b+TwBgl1u>3;A+dLE_>t6O3ooXgp*$RjrcCDXvJF`6xjv!xskj|+m9&AdWaQZcmhyFjm1}e%nRfe|JulF?Jv&<-@|VHMj6YK(?~TJ3S+sxSRIxUrV_ZTJICfX<6mu`Cdn~&0O+R=gTPXTY(*H!u4P3e}zbqOrU#8<haA26&n53u>DYZ-nn;3$r5!fWa76wSBe3)=!^J^3BLHG<xo=->7rFv0S$sbm`ehUO8ah`v%MtLhMA)&p--k-<Eui^O#AS&7YUR3}7-?zrLXrKA4Bq9l8?!-hBOGvup*G59O-$_j$TxWh?hg9Oz-JkKP6vxLJvzJ;Pi4a-1;^CY=fMRPJoO~>v9^nNxTvo!1*Qe`sveyk~qZNsO9r;c?a5GmXRgiGy#5ncwS`S7v7zq)~4@K(y5bfBMv*pI*X6aF`TmBw{gCvtvI7ms}((FN1KjcXyKaTuufjF-7su{8B%ZKF;45kUGJoF3C5{_)Wi&yIVnI1v#c0sNpDbcEYF!UjeQqvdRCkAF8c&P@j)^9_zQ@$2DQCaFMeXT<BON3@+M!;P`ul~LsoIbgMU`!Nl=jLWn_v%L$*Izg^-9T=YNRwcO7_)0;Vy>(;EI){drk_Ak%%S}C!o>zP9|~EX6(ETB`kv}2$g5rymz7MK$7=^Z9gs)n48+=u;|iM^*_f@)ts^$(nTI?n@OYk*H>Y{xW=G=*o(2J!bWA%gPS$%9AmTBW(Zk+%?VGY!I1<joDtr)XS>5lCy;&COE62)eJo$cqqATycV-PCSpgt(Jr?SEShNTklvlv|<4J*GfpL~DZ+8w(ogmG=MZtwfUnrz8N^cj|2f6)E@xMZXE)0&g;D%gto_PAKLwQ;%=Q;Yr00cX$1I(|xMMxB5+wx(aV-d#oOi+@hs72xsnO<S1wB`NB`wsn2#s2(I@SGL(T%j21T+Pc?U7pQ)ZIVam*4MDTbv@9rT)7*wp_4Cc=hLIP`fMU`#Ei_yot1gv(z#}GomdULUxU!`wIdg(w)$yQi&ar`)3<v2{!aahFF%0z7b^k~dgS58^6l#@5i0@e*RT4ACAwG#pFrN#5t&D>g)$YUy`(xa+Z^m+x3U!f=26lRg^~>Wn$JesgR-hz)12~z_ZP5pa$NfB>ICan;-^66A1B5L}ltTM)UQtvBz^{B(6))Fht}I<_U#`P8#Qd|=_UAv=PPqs3Wtida_;Kekwx%ig2U5|!cy#Q#)n0rZ)L%*xHm;JX2KGXJdn2?Rw^+bJwKSnPlrH8aTWUkU*MjX)H@A6%Xe2v1iiV~9Ndkxut3MaOQC()+{_Qu!qoc;LLVq$Q^<nyAXdUZ8!Q2Guu-^6M<G03lEHm+n85sBF;4{cySc%&*heXm|^qcTw**kti1p5W&4<@4A6?VMW+_`rw$R64*n<S0q$|ng%L~fFzT|P-!Am9j4>Q0W|?;n7HrzR$#zylvC6N_Gr(r{&DSPAufU<&;!T@rL^GE4Y!IGHdhB`f!N9OD%ySNpsCPBO*C!@vJ4Ddi8X+E>qy)o%FOGkiq{KZ%WeU4DU7L1hR9p3?>3bw-?bM5D=D+rG6p%%Kpi`%+i(;OXLBpo~zEsvW`?dE=5Rt9kwM1wsRoF*#><w#a}l=14>>Iv#;xRHv_1=;@*ei<p(_6e$Eo?B;X<SCFz#l_T47ahnvc>eRmPLziHQF@u^jwz;7B2V5il3*C=PLoxw(ru6k9MXO*~o0l!+&#~2-rgev9hPsOFjJ`W21IkgPcAyK4Riq{2b;I9bfUM&67p-TbbTUb=8<e-%KVE(d@>rZeomw8NryrHw#3Mq?9wPq)#D8<-8W_nO*dH~`;TuM-Hl{@yA|}Xm{TXgvZ@h-b@vT4L5)fnf_Rm!yCD#jp%5ZP-g{jb*Tr49NUz;$o>cy*1jUQ<z))R}be+5l=2R%xsh;!jYU);d94Yvy^MsILOq>M<AnfI+s68!(ZZ}uCjXt+z(FJd{g_={@}!M2J2!n2MJ^f_YZ3dvvy{e1`cdp+M5UvwnU-UwjJUaqU%Sa7L(AEWFOdhFb6{62LOz1PfaC-6rPFhvVV7O7}nxnL8M1Au0-ZaQK;oZ!2T1Wnr#C$zOgX+NrnX-AV=2fe=e$hiGsb|e>XvTc6+cK<@99Og)8y`S0(3ABE>d4q)K?InzYteJ7^C+PrjlWi34Sb)enBqCgyKfAi^Y|ktZl3Qr&-Fe_z`pyB(0m(wL-&<cT0MQcoUdYvCoz3s38`d@5$9hDu{w<i$Z9uMDcz8In44OlrKwNk=d!|g+KRFFGiJ>FVAsTO!u#+A~>TIo#ebh>s<Z`k8#9-f;p)UvP+x8fkO|nD|mb9$-fxU71earS@yn(JTlEw8(&rdJLt^1{{Piy;M@rq+g6WRZ-#YS2gm5X5(KfZa&24Yq2m#D~>2@yacau5fg7H|dwaVNy#8?$`W?2UUAUllVe<89TvQC@3nF0Y+P?w6126Ya(Y`(5QE5{iR<{E9znXKEI#D0SLzA{UcJnYnf2`_)$$!$0#JrG;MCRL=cs`E{4rEQIC$`CDSK`>1>cpM0-U*2s0+a%UJ;G3<0nydymW0~!VmKz$_T5yS}f1QOCEYj(nQG*fD2=ec8qAPsb!30uE<S{|x@adwBxXO&ayPh1Yv_&7mSfU5glmXD}FcHAcqYSNwa=GC5b;e=mKz~{|e7~zaqA&v{SQOnDu*LS|<Zs$+Gy?A7eZ<ostq|B^hjMIzl{6umLqc;RWhK$QZMpnP1u3s!-&9k}dh2lHa&c2PxA4|!;C^z?gKxm?sr-`A?0FiwcDNomR>A}knc7Iqx=|hnaOK$7VYP=32*K~Hn$`r?}dfS#*ckw~}_|8wsPX)nuvlcz)Vd|N%%UKPxGG$#G;y{J93{pSytY1^8se8Z)Tr;p(CODr^kRfm<%wtW))Pk`qwP@-cMBc8`pgcnBq5q(4Lp1^0GLirp>7X7s#=ay{<QU28sXkqbkt1_NC574|7qz5{PBDbOn8i0x1}X3u!v=h0Wu{{R1S2ijosiFv?x0rVB%KVuFc_mM11gnL#z056jyMF-a1;-m-{|0(#fVDJ1iqXwfm}KAH+c7vj*t3N9`2VoBv7NE<f-hKy66-Ttoo2Lrfh`G7VsmMKslLxv?RGTNU`yVQNK}M5jkEEshlhFF!Xtz2NKmojW@Car}c_(h3ppdC1n<ZUuq5%z(^fe_=S+a2VX0%5?54YEZvgehiFKaY)ncO0T`l}JnkncQzqV?6T$MK$dhiMy#zx%Iu~`?>1{xGvbpJnrEXRGELg?;KRxZIB%{3^*wcJ%BuMs6%GPOG5K&ag#O&b;l<(S7(Tiwa-Iu$am{N+J?GI02m#)_nBDZ{AwgwfnZzhIfpz@*jvCJF~<ty{LTsa9<^RHoel<%ECp$d~(PpaKr@6Q-F=NrYc(3dz>u?9&HM%wZ*rMd<-eo?P4B?Hm|FAn{hs=Re4jv>|{jw#GW_~OMFG#5P(?d#PZzu|XyVk~R2$p5>us2bF+?x@iMaoH5>aNfLpuF~U}rPrDQ!OGCfx=byPDJXAWXG@(F8FPfEMuBa7Adq#1032Zw(^xbJSw`V#lBL(paw0|>BFZqGC4UhW0MwaAaTN)s-kV&1#^)UJVvMSX4~bcuDbm*o4{uSa@%x{DYsQ|)^#+~s7+>6A2ek=xQh%ELw@lta!=rFYE}&mKiN~G~-}Mj*sGe=*NRN8!Xp~+w*`ioKI987o;5DxhfZ;gejPrWjG1Kl@WsiNWQ(Gt3HFC+aX1_HEV)l_fgzL{sk`-&kk=mtEv`YZ{UUXz{c5GR!>YMoUxX4@Riql>HhV#Xba+b&zjnn>w8GxOer`Ok29!t<nf<rVsEdEluFQ!x*V0+xR6CYFyN73!r7pHjxw%i;RqE(Y#^EK$L@DL#>*lk`%KLTez8a9{fTl33Z!6VX{cyq5TyjRVc{Qd(6Y$S(<b@Su@$nSUN!-0}!abnNysgSv1G>R{MP8nSz?pF0<G>&t8j?7O>6?E&bq@J*scVR_nldUh!x7v1@tidT5#p|P#cp)%VK0TVINjys4LcCu4Dl2Li4Wy_+&-TmoiJ^ZLfef|UUX>16Ta0%nE);3t$Jhf^A4^C4!Hv^EF^~NO)nAkDke6ifZH=>&%jValQ5RHl-!V8e69>@|in4j>w4Ul4Mlv>WeV!=0n8(#rGI|J$ry8riGeV$sZBID*!|K~ImKJigQR^#w44zW@zZ;A7l|1WTgCBM?-JgN^sI=u7r#;73BmcQtYy~^FTwl6X-z)2J@c{>4e_kEtLE@ZO<JOKtbtJz^!d>6+O7F-)>yQvJ2dl|t4K~4M$5~ZAZx=@d4u-Isy^1C<Cp3@fdX*K43fOzw<HDOb@srV$OFPPZciGT-&Ql=Xd{I<n(Fz8dy(ZUCzf;PpwVUN<r0}(gEr;zrSmZ8!V6v*+e6-9%Y-9FQ{^i^MBBF^b^Q3hESN=KQMDGf(WxalD|A{HVL_h=f0>8GkZ@m)T{JQ_=zy4R<;Ps4b9c38s-RKs<v^A;iasG9mSofRJoBrM3Tu6^PTP=_bh#);#1do7<)a{@A^8y~?LU7#f+5WtGAwcqTJYy(44t)|g$DLQm7OkU}LBKg$doTGT`f^AH{S+KY3QlNPwr}I*s#cR=?+B<`q3J^Vf-uzlzA(ww>J~RCgJ7X-a~w}3?hns9)w&_;7M9z@)1#e3iA`#!8!$L^zkR-pv<e~V12F8ge`YXwTq8F0AJ20n<ZyEYpor@$RHT=;&O%u^Ztsf%PU+a%j0Ik>SE635g?rqe+$F>%Nael~*JTFLX6_AXWAC#e;duS2K^;9n1!mE{{aRI2{nimY_Y}KDniJZ!+wWJEoFa6nf7@O#3&!(u)H?3y?DF9KZ1bSkt|2Dv{Z>zRvY!KO*4n3VoZA6+iTs7exb4q5UYdgYhCb5?(@HuB^hI~nZ5?!?KVj8YHK1Bnv<_hDzxZpd=CqB32;FoF+8+1w;_J66-GZb!#>%0+`(@8><iA)})GrTPvlKSLD%lEzeJ4A|nGWQ^o0t9e*PKVJ4K#@oO{@8WnP}(q2g*~nuPFKrF~YWn)@I?FwZHeDi~oq2p$?WutNH7v(E3`JP96o+7G>EwhSI|-<gbbI^Fe244<*KSVu#;bMw)GN$c!P>sSHfvU^w2{@#GJCAe1O|jDUdN-b=xIwRo{uQOA7ekY`?i#0L95G3g;I5s=s9`-67WOH>8pCZi^*IYFVtG~Ak=a4&igK|Q2Ppm;=>+82}5qh5!=D3@Iqy%Mw?VT4dH9Jp2d2I0t<(&=XH@BRE70aOeWUsCaR?<j$A+t-#PpozYnhX%juakt&oZ<l{r@8zWr&$=%vVKEuBugIMR{4ddmCp*syo@Q6)cLB}bxuQer38XM;%?=CdL}RP-<J~vD&|`?1mu2)gZ+FvQ7?Ga&clSA=IF?Ypt>f%&?UN|<D{5bnkB7%l2XFa~uHtH~9VDMW{f4K<F2tr7)jMzJujkd*R`QPLG}}1<MN+lP$3YF<v?~xFDVmKFgn}~6$mAW`$C34})aV2$7{BbH+^~BsC9INY=EU{+>Qm0b`s|$=uah`>5g(C6!5H2b+$#{rF$1SvXnp;;*j>5_Z#40`bHr1c<JuJqP?B>K4XgV)tyq&Up+h40jK!ZxV$p|#xSVwC5h{@{r1=A#voe`X;qR*@aAMYZlL7S<@JasqN#&PMoQBKjq4Dl&nP&B^Xu1xWeA9FF>`kM@%}NRlTbK3E56c;>m!x@;19dw4>3Eya!}kLW?(4I^L8PP@sVGyeLoH4FO;X<x3a7gXEls(sEjtGRh8?$OK=gw*K&9gh?9J8rIW(WkmRlAi$^fJ@rf>jg_T`s<|M$7^r<pXmq^%T0@3+ZnawRnWdJxV%(Tdx$IwWUr-tGMg?DFC+z<>nxXWjjzbP1A*?9%JA-ht~65_qrA4o(81DWI|Cf`skpYw4eXX!M()!hQ&2oVH^InflER*b@7R5TF7#?LUJfMU}wB#o58TcZsA&>Y6kkSa_N+8caMe!rZfi7glOWOq?BD@SpA;w^zy3hdGYM={a~(R|uql{z_})eA~_^oy*8bbgYRxF0{g7sUV$fJ@hoxOHcHYP~t!@!j94w(GdKPHQF^a4Mx%4a)4$y@Dwj4XO`Mx`gel6B{TRqsmsIUgw)XumzT%M!poG27qx+v9`nZ`7Km#(h2R9B0tz^PdyobraPb<NB1_a>(b{=;DTzlKYt?PN=~wsx)1W(GP^p~TcF);VC@eWm!1*>`Our++Q9z0xF%u8V)ktKKmbs>E)hG<)@ev;mLLdSpzo&MU{DAh7Cl%9K&*$p^_o~D=8R~Dae!UiBC|%1njlV?24R`^s`E`4!JEZ$D&=BY>ymfZ6EG=EQz)MweP@-ZhFzl<OVS)I8L|CN&2BRV_K<o<B(yq1H{-z0AlFLwdJV=6+gtB9)8~R?M%dqoIkm&XrV>EN2fl*s=r7G-OvsshKA(QRP#xkZWQU2`UBbPM#-bNCm<w$ChF`OLjw7;G};JiG6Av4?S?srFtI^B&u7bhQiia@B7>VAE8c(kuENDQoVt7M7*ogIdDx7P)9$=Okmhe)6ECo4<x<rEapj@~EO)_nv1MgM^>IQ~JFs?K6ZlTJ?k7bv>b*0W<e7IO^98nC!n6sMMR3WIC(lA5vusS<t&KloLUCwSJ6Z@QhoIfz-AJ3EGkD`=te@At0S)<tZj7+{icS-2j4_vMv@eA(2A!xe4Q<VeP(a@L|f^{nWgooGO64;1R2MhXI-u2$e@C)42g$1S8v!s`#o`;`z2+uP~YOQW`APDB7{?>{`af^wIcb>-y^-*R$&Z~}cwc_sK_P>7r(POgwDfQx^6nE)U*!9`;=0t3`91#FIgE)V}zGS8YvTf^Gx`dv4P`agHij1Y^@&dt}H=_EHh+;8l+;EEmGrSs=*pMX(+*O1z3KjoL{-Nm{HY3aHZ2@VnU0E7?<(r|b9p0}-R9GnLl)L7}m&*9IIU%~ao!QA2Dbguz1y@<;M05ktmnbk4=42IPn+O3sRpKYZnei)xRZB^tXWkefF&}%U()Y51;PE|qfG_*&U_PF>lFWekA51ZP!uNy|>J9k`qi5g!nN&fCrfG9DjyPAgD6x|w3Erb8&^$Sw-TqD@CDGp{^#$`C&`JqYvK9@ep_yB49;O<;Ix??Pqr6i`AT@P&cpJ<tOc%(kYaWiNY-PjX-u^{_*Hoba>#_F4sWT!Xs`@Jty$r|mf_D?&{Y?5a5qpq)~Eo~ni;qERH3)WM-Ie6#rc6Rci`5p7<Gf?GcZTrIJA!8{+No)}N5#gE5k^qMH;|48>2zU+>VKv5i;3;R4O=c}-2=NKky-hnx0s5p;9+aF$SOHKcX?TK^!&;rR@kpYK)^xmwJ9(Y-7VQ;jlqFBgp9e>w)4=P^%e@~Bu|tWH>jQXtdGt?`lPS-K!9ug^BLB0xZ(_#brgd!r_Tru0n5~*)e!Y@k6O&)DZrndVP4?64p{HU1jy~pu-$V>hnEa9N8%Mig*AxAKT^yrjg+<-#vv+*R^<A6Qi7MR0XYqU%-CzIElU;ZyeiX0I;+Dg7;jiPp4OS+rWPqXurn9}Vo^nWHZ6GQQ(AR}!25=oq333Pg16O)thOLj0ZmfIJDyFJ1RJ$<~F$8a)HLAY!01~j=tH>DxIYz0NxV6L{5mr-2NBX(cu51JhjR%}`Qy6^CU9-5>oj~J+T7f_uaWNA(_99-%a4>}Q=g)x%bPsHH|EK{%MTVI1fL)FstA|9-=#sXkY1S6KYnRpfy;0Nx2Sy=Q#38v4C$bKQ|6gz0o1NdOFj6~+FcEN7;BUV^yE<$?FKek3sTF7N!w-`q?N%6@WHCav?0fePV%63}?q$a+4d|Hbwt@@xMk3r_l3}AC4~Gg8MP)aD%9(^8l(ISf$jL@#22h8)pa%ypxwM#NgJdTWDk_DZMPxnQKRUWTgd~P>a)@{YwR@t|Ti-)YKB`i+PhU<aIEmoxD*hg*8n7|`cABOmYX#qJHz#I0;}Ilq5p9m|+nr~LEDbpk9761f_6tU;BUq>>2k2Z7_Y{`EHhX=dB=o;v$zm5r7JPfyT~Pad*w!OrWXaPHONV^CyNrjCybeZB(f;x7CHYoyHXcSE<P_-9Z@j+vc8AtjW=O;<7HI7S4|VI>_RC~Vyj^0={hbWBN6B@R3XHEAPj?-RCuR}Pu29lhKft|tXbaGG`=Z-aasq5`MwYIW8DBS%X%VORAqA;^>W4&^?xe2#@gSKql<{}t5PL#$bu6vn%n_KW7ZN7n5-1UH1rwOK;{xCZOrAnHupHnAUKbh-=|BX?1Z!eyp*kLt+RhnYSUC?RT}oyJ;{fMn#7cMo@E3B-aDv&(xWM7E&?7I`7pT<f3Qcr4kXZA~^~M7~0#6aKo80m=(Jk6(x-ROggP0EqCUKu<L=P*q#wEfHT<Be&ZwUlHHN5q;ZUoc+#2b2j*-+U@Ri{Xr9A0={6r$C@x<px6(L%zx*Jn3J*IP8d8QE53MKL*)L}1UIAxXm}8~C{1q=41nW41|+NHmK8Q$ftL*)%;$XDuOzL?$1!cD~u&+YhEo8U6AH(ka7;h;P%PsaHnzQ)f`_QO5*2j4$djz{HWz0Pr-<x$UT-b6WtvF|u>hG94&JvWkV1!*3!3<@F$rhf4!K1<EggM%fIRJr|-4_X2c_rqg7u&>Gcr8XQoe$S-6Hh^nmAm<Pc4Y2!{J3@9-02JtySZa^#GI()S2G0QrRUvh_Z-ZaTe^nyMg0PW#8Qn=n9P!rl$c(3GI>w}9|6{rnjS{@CU>k7-$4giw{7@RY&9a&g|Fd#rYQ1mx0IhPLO7djg_-macgK%ZQziXiFgz=l@~o_J6wVSmGJhXeu1m+JtBoX$P~(4!8eHl9?|IVo{UycbyfP%Ux79ulH_GABd&!CBK_2#Ts9QRVFc^uS#hK|04Jz;Ca;^87ZKtYg&>J0?L{1)-ba77{AO1I)yU>{%L;pi=*dXbWgJ-o?<OxYs6~r9d$pB3>*eY%CkzZbXiP_wl$B08lWZ*Uuwbpr6R-=fNMS29u2d9Re_vb>LQ4GqxFSVBA08qhP9F;d3JfxpsA&D~ZNh0Rd9q9U)$P0*+~t$*~V0Q<D|Iyn*kI#h{P4xUex*9Rw{#_}UAryFv5;&>$Gz0sZB4c_NWU8I-v(1$T+lwH=V80JmWmPQIL0*@r-VaIGX5=fu2!edcva<dE>$PLwLj&>CP1sfBD@HsnY`AUTU+rH5Y_ssUQgNiqXd2fN&aJ5(K7%C6sq{hJnhTycggyd(^vacoqQipR`23so*WfY^ee(|T`2;0Fe-)HMteKQ?o6SLmcQTO=+Rg@`$b)p%UG+QQRLu9N7E>KN@qdL54>oDsHlk2UU?#}#%6C&d=72@iHW-XQk)gi2KiCIbAc)Zo|Pk2sAj(FL&}5eS_MIA2c!r?L#0YBghGH1$KrU<mnSX@jGoe=C&0s0)sfIAg@SYU0SA5j(|wvt&I>N*TX(h>#W-Jt9PcJ;>{T;fz%XFToU|V*#p^6sUj0OJd8)OT*5b_hJf&-v<s57!E2~#uhd|(@utn5A+El$AP|rJ)O&FDQiU}Abs$S^kdpl$iVTiON7W4qX@RLj+nGCBj<U^dT#j~l({$uL~1CNjR$c&9*4BxUC5Ccc5FQnp&Sn=bf9*Xk?^FNK+s1kjJ=9Ppx9Yed}9^wqHhaS#>N9&7g8QQd7Vt6I_U8WMnk17m<idUaN*=y(SolJ$0NhgV><$;rqm@ZIlvsYx|JgULHeG-6zt?2jH+?%1Rx0&m!i+01F?y%B|YF|{!Ic>i45vZY}FRvai}5u@IU@m!vYyseCpJx;^cXWX(NsYNGh<#9{M*K-@fERR?Ud^slwT-<?5lq06G*wEVfmFJc^ElphJcu_CkoIod=zFVM58?yob~e5I*%a=HTcU)zDEOjIck#>0>@%Rw*=DWJCc`io}9LD-a0Km_{BTEJ2#;Y1kLW$MdYw5+O=oJ<@JgvxQnf-{}vBirnLz3Jw+Ng}#VSo+x0SePRka8KU&2zfq^C`J9RQU(}~?H4x*#XOhrzTXK6qg7Pz{&(U}3d5pHy@%)^+jwut}9kwASL7-EqyD(7Eq((Ih-Jp(=BUDNlMhlfsq5GGPYoX=RW9Ibkq3Hy0w5#$ZJqW;Sz+Us7n(y>0egXn`b~FD*(Sjq<Zj_G5MIMCCEvitueTH1fKyn_#7!Wy~A?b>|l?aTjqM*zgQb78S<D}_O`{25uFrrq7uxFH4HGk&8<?%<HgLwqND(F~LH*_%OZv!$`7V=KP1S2anrltx0ugv<q7iBi#1W0JGav2MyuDvoaIao|`8Y;u<-OiRbIQ2o|ARN&fvmn<(2kEG!0aXwRbm`E`tif5)@o|jA7L)HqeuRtWO1j9BRhiVPu?8+Zf*29bnazEN!4Zrut`uBhZ7IRW^%09C%w_q{Z)2%SJiuH{5YMd6Sl44NVyT+NjKoFfVRUxVcy(YYoGpqb_T>sFaDM_?Sj%;e$-2&CU_+39A<X4?VjR%Q48pvNc|@gLIKOOjWevFn97D${6`AKgFoK~}GByI`DJN=X3y=dL88mefR+q=dV_m|<hFLb$>Qn<#K8+_3NF~RVMm>c7oTt~H_oB;!$P5sC5Y$9)LzPenGKfncMRUCoFHxeVH1Hecpp_Ma!#Fi#Zqbec`&1|@tjtW9u<+u_aDxD_@uX0tVP@qGSn>?qlKaiLN5gy=N&KNod4yJ77~4ZdLkV11I~W-Q(AGq$;+PD<T@@y|(L7>wYxFjAw}lp=fUdD^CCK6!25g0KI6*ZXc|zFMeSO~*%)v^8?*$Kznh)ez9*i#G)leBBej6Ez+^rUC883!nwb=qO=XezIE4M?#-yxu0rY2%WmkiYM!F1O=TMU705&RiCM5(7kqM0p0G5qQwnRooJ`myEqP}t@=!0L1sApoMCnSdF93&4|V=P`2RmMH5}u|+qS8%+QQ^Mg5%r-4P&P^lTuYs5JaMyXtbxhY2$4)ko5lVQ4`lb}3YD-cA7=U$B576rLQmT^c1A;yxqiw;4cIV?ub`?RnK@UFw1U^`LlVT7+NTP$-SVN%%~Y1GQ+5V3PSvNg0Df@mV!<!^Oz2m&c<F?bQ;FmbceVw>k!+<H$&E-~pO1oHfiHZ*%DE)I#ZumW~|cL?Z0HW^?`%qL)8j1wzk4MI4CS`)UM7F#C%5f03GsV*%NSX%Ic*Ps`(mqHZ-{t&GprWLOL$mpw<_(mAYWC+(F@cJXOl_R$dh;zr}kx&l&Wg!W41pOP`V9Sc(aNjHmJy%F8dP`6O2#CgP(F8*0ntP;v;fTG=bF7FM^Jxdtq@{1)_oA%o7E9l;(;1;QE0?~W(`XKLRMaNW$J)U0pkzJ8^TFRl1%1)bEV!6W7}OC&a^XQFFbo@81hW}{X@PVgi2%_>J&Wj=$Tcv*q8P?AL7yiG8t64Uj_Cy1EQTTaEF2ytUM~MwVKLgdv$BG@&1_2-?S-LD#9DOuj#F^At16XDYzsYni*tY4LXP1J@Yv1zmVr<{(<_iw1KWvo31&12G;s_!&8eQAscRe^j^K)0Dqn@aSvIohD{9Wi8a?eiKx6H$amr<j{V{izj~|;jW7}6ayv{rb%pn2=3=>01$xQtWp2Q10Q_Mx?AK8N6BV9>PWiLVTIO1Jes!WZg3fK-G4+DfP@%ki$?k46H>DWv=WJ0?mI)`HXDz}d0q9DH6Q(2dxjd{Jw_4&qQgKR7_HzN)3?v7FZM6L>-1|FPGpoeKIHz9I2ie?{S9KDLrfyt5rd*POKA@dG{_`s|i<a;=*6J@MuVU?uWGcy-kei5JUh^vJ#$DotbRn)7)yI^C_HF_TSH(Kj#YjuDL|76aP$VIfH0unLS!kgg^QDC-8fsOU-VLR3zmqje2hz|8^Yk}@Q3L2}S^@3~_lJ2Z%`ea;tS|qS?tocoliOe$-+9D>#0L`}Vn1WGu$crhchB|!TJZ;f)Te&Es&Z~y}h!*-G$5f6N9UaGWwF*j$r|jXGK?AN6-q@@knYSqY(=VhTjU=eox)ZW&%Z+F`9?uVaO3|{+OkVKbfy`S-L2wV)GJr6Gv&LXsY9Y>(=$3Rg{!<JMx==BEGnxr!%a!h9X2;Ku)ji8d`f-mICKR2W^w<WT2$PzpPHR|}taL$c2tsZ|4|8+qWaG!mGBc|)aiRync+0lrJjdS0+|G)S+FTb}TtX|yV!{u6n#h*1W#QrQ1?vf2vk604rfMD|V>hs$02^2+k5mAok0893NuTy{WlIoeU&bnYK2gSvq6OqIW_);#tUJudNr*x!fDnc)!+q{7!{^(F+3GWGorX0KfcK$GX2MFy7}Ro*Z$sS?SUXF*jt^AfVv(hd5^*FEAj^{(VLie&bA3}O??$n-B#6{-1*r}vEk-t?erB42%icF93onZct;{QXheEQMP367eVNS?6)`V!_Sr}IKP$43SVhX@0$Q#EP!Z6DGK>RqAkAr100~t#S{#N*$sfvl3EfFl>TyiWR`54v7t*bN0$WxfEm*We7gLXz6RNPs=`!}N%=syT^W4DZREH?RRTzQSoM?+bzWJ@#sL=jDzYs5%;J46jtQKWkiE|D1R8Ms+`GL(ZSNt~f?1tV~2+Gy-;7ZK2j6i!@l;<Jg~lzb|Cd5(m2g;uyEHMZnQ2q(Cz5mfZtf<o*>Qis)FE`*BVpY2c?YXSv?@;a7>n5-%}h1#zV^o1Z)VeFZ^;;Ic2bYL-poGYD28iSe-OO6qdGjq!jLvL;0HHjzIW}BM~lx99xpPbKB32^R$It<^H500+Q{bD6Cmivc>4-q$8w2FBu3`obS2h2rNN){Zb8%eg9Wgnv;6D=cEZqAeIjdBqSyRpzse*xE)fg!8hG8BzfUFSk%+RD?Pos0~x*b)vzc7%zYL=KcJAKi!<r6ckQWW93h-B2y*FC>NL1{G%a5RqWZlxC*SB_{9S6H3;orE`kHi)5fn@2qPzRoPQCPi6*g5aSwQk4aecSX>aXQi4`eYHsNk?MJtyLf{!P{7NbuyWqrmlG&edi!3E~gRB>cPM#FqM+sW}J9ji;{2~k<`t31$gH&ZibV~}-wAeV<MhYQzUHX=+XxK7^!-|~bNM8|QQ%hv-VWQ<Z0jy4zVC<H)2oXZZ?F1O!m}vqQE<|Ftq#+P9MH;L$Ea1VJFz7J#k{Tr0&oC{ln}?SOxxn1aL=O1ot}+HgLY$J+*2Ic3!s2XM3PYtbMD)hcP9kj{TOJh{%yKme-q{i}RaQ!PVhBS0+xeep8M=oox7w|dJ`p@y<`)JQhIqEj-)w<o&)K4BDtJRYFLSEdWD*LMvo<1-Om<!B+{_qk>1UOyFhdc-IV}XmEcKbY5sF0Hl6Fd?d;(cH{wA70G?MT#bIW~Yq%UYEb4RL*MG0I}mfCzip6PrVznCQwp`7XtBuar#5=2SAA@VYk9=PRm#sX?9y+_#cqzv^2q^!#V$~roE{=P#B;Vf%>KA$yy53>M5s?06V@z{y1a;}%b%4)V!Pn{66rk_>jyBHyW?3V_*6fu3US>k0pvTU(LAa&0&j4cBX4<47P(q^9bA}&QTlm0|bE(a{YHun?eN`cI+{Z%fSwc@3<R%!_3F^@7lTgL&mqzUR!ykPyui&`N9&XpDA*i<?BW5z}juZ~Ho+%j^w#m~`ej0h(cosrvG?k{O;(=_}Hf*@G+VuENVGg})s5V){ql`|MyzhY#oN$cd{rGp}C$=2wcw{|TPkPz2phO^=VqQfw79A?XC#+DcoRxk-hww^8doZNC32`wIfXxeqCZ?WZVFwQCYvc*P^MJTt8Edd3Sb>C->yG|#!`bOkMa*-{?JhzzI5eyKqvgHa`kYg|TdiJv5;az3LP)>HzIz18~On*fF4DR^NM()1j--V7mT|orQbchi%xbw-}YX>_M9yKu@ziv+0$nnOlmO{8bWHpI;843M_%ADF<HaRt)!;_o8&F;=Dryjm*^s1Q7*mFFi@+wjzf#0ZN-kp3@RrKI0ig;pE?=S+x^+C`G^>8w;HX$Yd5mcgJFC@9IQ*Bqg0lR?hC2-F;z&)vDT}HN5n8n>R378@Zy2p!;g3XSn0%Gu50>4np5$|t~yEvfk8_3+Szp#j{9G>L8^&$V{q<^ufI}~Hz`L4aC%Nzwh?F(5gY>vA<I)C9lkZR9D7<4K)y92e;;L=Wx<A(@FqxF|W9Ufb>B0)|pM7Gk1frOVa3Q1XW)U>!{Vu>25S4JSwVUeI?lwh_lR3sqElMJa$9uWX1s3XP1+_K;cG|sIv76##T8v+XK`v|Q106)gAP>BE}KFm#&tJKZ}2J9qbH_35^9bzRG0d#tgqWGD9z*ZLC&?fHVMTq$OGk9^yFFydKwR;0d!LbZzcE7#cZ^ZVC5V9r@K$<Qy-)`N8*?<Jvi2R7k&P?+|Ge4Eu2wYs^K*N+$EuF&Xl{uCSvB0bN@KXhC0}HxEj?BRK76jVOAv1P<xNIX!)?l<(7LH(8bKLDrCynnU?XB9d`}VAD0X*AS#-V%8?SFrgJc+pHA6}w98EQI0oImWLe)W4IO6KCNL5%$j4B_^t#?*2YO&@u@SOGA!^YTpU59_MeXCDtwUTMZ6YVqSC5R_d9Iv>xEhvEFz3k>K-Ai&7u-0NAmRp{*dTRtA&w5{L9mPTnk3GlLIaPTZVV<XaFG;@*gwVNd?y27tX=!af_U_Sz&3!z~V8&HT-LxVkr<{YmRuy~NZCcQ9m&I=TR4^H+z^7QUs?WgY;iL!|u(*%=kkbxr~$ELmY)9Llark%UC#^q0hUC_+i!J#lG2;<B1#~0LzKz^v0kZTU7>K_!4%BE!~VhPLegor$z)_8T1Z+Q}k31UF5`*R*bY3PZ@brKXT33Ub4P#=%#^VYD2PcerfLQ#^{nidnT2;M#PqS<j@EkgS4?D^9|4{h@H>QA5LjZJ$duErM|0vxfbC$>nWj^ug?b^`dYD$o;QGx_3v$xpPFpl6RbR+~0jl4q+TVXj<fh;;$5@z;HefxhkbgCf2^Bn>yTon)W+N)Zm>AsWx-U*D)oBgR7@UXI`FGHLO7z<mvCFj+53q_-h&3n?KCLe<3fMaWzIz(!NnL>@oOnnV1J4gpln<=U5upgfwnDu~F~m^+GOHmZE_o0OrXCgJFY3^Dx!m)&5yhPbg<_n;zBT_sQI331XaqPl`ubD2fD%f*?ZDf1MBa1zOWg<@OMp8_)Lhy<<e-E+`uf>&Qlit$sv9;EN^Dt-MJ_i%$5RyXR*PI{CK75jO54Z&<zyEv4)dhTmf<Hj-!;?>D9J|HA(1-sGkyt;1*OiO*T8I8c5FYZP+1BHW|M7g8S$N&&~PC|_p#g<{bjN_^ut5kJzI_YEbmtu|($ue!EVyB83%e)ki+aMBqbsf9p3nksCE}<If0rGl`Q1ZUdHY9s!()!iVbw!1*>FLMSk-zCY_`lrjpZxg11eWvdQKu^uM<lD{3bzr8l4ImX_qIp;yt=^>H|d6K8sDv!`k}vy^6hZj{?COskSN0Bb~Goh@BJ5zj-KOr6F0B=%y#eB@WJ-{ehQejLeA;NH-z765nS=}<sVwx7t5d%7lYO}9I`)r(=WGHv9-1jS^Jnz#X}e_i7)@8A7HtMJ_E{&8nADV^JXZZ_R7k?)44i6#Hd3Pzg99TtM1kI9bx4Cmj9nToI?ZlXNEI(R#l_zQODPfzLuEPRx^Ka6E+k;y^QMChaXE;T>QCsX(*m)lGr{D?pwnZtc%or8|v|2zc2pUDx2UMR_GT&9n9oA5wVh+cr6fc5kZm7mMaL`uyqGcm$yr)2w8es8pd+}D9O}^`;szABrq*J^r#T2W&rGC!fa{^WT0(DmRswEu!^|6_$gNZ1%-v7*5+j3M#7_j9B^KwDbZ&lSu*lMQ&pnc$GVcG3w51dBsNi>a+x{NC_?5^u5|?C1xNM`Fw2SAhxUa$TYP>{mQ)sI+3W1=XvXucC<NJFGBA{63E^{d^J5b!WDv7b;|#7>*Mb|{v5KoYQve{L5)MR!v?c+buA)72dx9%i$^mbndIyj|cpHgKS9=U_LvvblT|%fK4ph2z^`>eQ#pp83^~eJb%tTqt1rX<=h&l>;D5shhqr^g1YpAxtJXSy&4v06Q;E}s1%yKT3ndh-3R1#HqQo!0}y_4%8h3F~kNAf4*x@)ppSXC~diL^6cVJJE=hec>fl2Zc|`VXtALMsf?jCo0+W-d}@E{uw&g9nA`KMQ{nbUovB7Vd<l3=1szSmi6wPNt0n2zUsR8>Gig1?ZbWsTl1u^IR;ydHz_kP1Lj7-YrOu&&<d#BAWT2^{7Gjod4Du4wwM?-C=L%fG;b93ym2!t<(RQCo#v$n6o=>4GQm;h<(68p;FNry56mjTv(~zSr7ZeZ9CS-$NLx;w~4W&=X-hU6A7K>I!V9MKV{N7H-@?V1*ewv(71I(kO&uFazn56V-2%{TTUjsmg}%S^6KM>woBupb#m7a=uR!}UkoR;nTzuKqYw#LwzNR0!v{-nbJ!|my3mej)C`BQRN7MRpOwhGU#?08nda@s4t@HNs{pYSER1dY*O*M+E|8^XF3Hr_-|U?&?sd8I3bam(dLLPt_EEv3Z&*LQUVFfW#QqEqnwwVU5!39pH&MXGvMJ5-t$Ab{C6syV?Wk`cxBo{&?%i7ppxDXkVe9K}l~Z=~R?~XhitZ6l>qC126OWX&Zd`*xX6;xET3-xHowy1*XkBKl3-!yY`qzTVjbusdhJ4J8lUct5u5NwwuN9HF8)aqs-RMCJL^8i9zd`2J*G7^N(59)KsH|-fLH)lPj?<1R$;-wygZmAq5a3h1Y01;Iw_!#zgpT?V>7dYw1{N9`Uqj3kTq;HV*zxIMiR3Ezz3wo695nQ=5#mt*i5vd7yx)pqO2eOYQu9}pV&}c0d9~Gocm2~DG|fgwza@z{Ngvit)5oqFmTuO(QUya)<N9UXNPb^Lo8!2aPwMindq+=cDH;*G!oZds08?w+h(CVI<Ahb7S$krzf~cMl%y*LQq(JuB0B<80Yc>VY&R9^%X76SGdzd1~*B8*8fBW`AS1XB?S83PwdGU7P3gt;Z6r9EZi)A?Z<l9J+M<XPdEop@S>|YHNGmA*+Ayi;qI)rrV*!BE!M;VdY10r$z$DDEL%|J3uL244Q(gO2P^xjwiq@|r~A-U*j=hkF176w^oyW>&4|MhCHjyN^;%)V7~0x_=cMl5BR<;~uI99Gij(=3wo+d@Q^sy;;+!Wi<el#?+64?il3oy=;Kj4h?*rYuM4d)E4X=IbRG<>7(R4+7hGb40U3bfHssUbMEATS<(?-bdD>AF8ifa3m@a<!E<2B(Z$($RR8|cimI>n>~bSJYKQ*_`!;?7f&bpjrYZUEX&BAdBdK_e!9|GOVjMddc2=*8VrVf^=YeHv-e@+z!RYr-}lquGOlD?-cgYnnY&7c?n<K)8WxEJ9P7P5aw2n(INpdqKBH&2nK?RHYHPY$6<zIFf9pvM1{nH1w(l1<r7<w`(6Q9<)L4VP&2dc0<Z`&jm1eG9G^e2!heow&6zj=|qY16!=o#Zd9D<j+-ph-cF$XMyxt`Q`<_NjHQxpmM&8|k)q0zY`xaySguIPg6(V(LZ=vl}a`fCOJoA3w{NoZYkr8%|Nvzg<V-c5*Jmq|~CVVR;E$~oZ}5i9z+EDM`iK^!ig?vs1QHguqNsqaNPz(vi%G>j0}rY&?IUJM!(;d&Vr5GgxAKv?=y(X1&2pnlpdnm5j#zmP0aHkndsX3{yDZ&Bop>E5bp>A{OxwMa{CPjtbsxk<dNpNf8vJu6<_Gv|MLX_wfoi}v0RRT2DMXS+?S^UA|&{`pIe;6HDUp|3lNH?rn?+z7gv#4DT^^s~1QERrdSBMN`3B(jmcov3bX>n8()0}}~EBfOQ>${==Z*KPFnc_)4ay2<CcXA+_$JimQ`u6f$^19kNxGFa|xzXk1U&**-!_Hh}+^}Amv&B~i|`PR8}1#OV$ne4iCI%1U^HJW{YM)y-r!WS`{<T63*75Dc!Ie@41t2ew)kUq6fT<lKvV%x_qtg%>Z^y7kg#7ybLugMze14c^(Df8b}Pk)h>P^7MtJ}GY9jBbRWq&9qUPm^?4P#xpc@6Do7rS_`dI~9aH-qWHEVM6N8!`B;s&%MxNtQ49gqS~X+lh6v|fu54>&2fLF>q#k7F(?~Xcxf*<!^Y!k@w95(Axw0qjx}B%c#*FRZ$DHd`99FsazsF=AjPSp%FkqEH&WfD`m#J)C1D+93aYP8Xs$t&Iirs_aH^RnuEXSO9Pn=SRf#h~v_idzXk%S~V$LgTT`m`*t<f6fVO`uOktV&of~w8>E|e==?R;Fdb>@(OUa@L>TCE?W((IXb8%mZjiUSi-70jl`C;cyA;&fwRc*rZfQ`SBumpaW{z6l|ZQr(s6VZOT8RwX0~f(Gc|mZoELRQV_h+jH~YG;(08yU&FROkxK^V@Yfj^IJcL>j(QbS()`Z98_*7M^q0<;^z+EHJ@)3XPfN4cb7<6|3ZJ<qoURG-yZ(`f0e1?P?>?NRv3V!p?F&qU^=&B{()QTQ>eANCUDFUm(fwpNfKiglI@bpC8-$cIrHipVl~5UA<v8JQii`&9YP-cc>F?0AS^ICp-|ru0Y^e1j|8Kj@}6)%ilSkYF_(Ro#h3eVbu62?4cBX?I=6DrNE#I3eeIUCjbY1t5J7Db%)&|70Og^VJP3MT8Re0#lZfXA%qMfuHDrOM(Uo30F2V{vekcWMOOjFl)b1$856J;Iut8QFh_+VnoAoB-w@UurKm-Z#e8<Wb@B}LGlx#_Z6qV>6E?ys23z@H;^?J8}2z&F$7m@rRZ36!Y7$`U;>RogwkxC%7x)KmX7!74%fCs>dYaRd*s)v%)K(~=Xpau(oivqsp(;*hpt@M&*Dbo|KO5s$X9cZRu20)pTpE)O8D!`cwwv;y{TALp=452{K(M7;<dVp>_g7<<lK@`uB2JV-cS9>^+IU~u9U5Ra^2T949c#&^27LPF!=_>S-x;u|P$q$e&84!5!jX3p+W+cocOH>O9LdFsdG;@qmGYJt8Xl%K4^S~DJ1VcjMZ*WDLpM!oRuT9QKyj&^OkV-e8EOKm=ZzfQK1_A-tGGOybAag(kY3r!YY9S^m&{d+%c!nvebK$uaa{&&ZfPhAox}u5IfoxW~&;WG<_8lw@mDNlLVqg48S6y<FOCUWkofhN-w60QrVIXC!<iVK0D5HYep~^pyBTI%0fJz+*YSxq>=N$7QWY~EqUpPz*WQqc3$U1=tS3N`)A{+8sb=-DQA!N$Oa?FM!`D4_Q<!<!|md&2QECLlkuM&Puk3m~r`U}W#ZkK!&v;@?W$K^`)2ryOA#PBib$MzWdZ)R}IFwm9XA%cXQr05=Dems=iN-&#DvtUjJGD|0sm=jG4cqmj8CMu<|xS&^%>;hi|^0E*+NO;110`y55oI-UaMzAkg8H^;j8mwD~D#XW~uwD*~m~N*<SP}Rbt~jV|N?n!M4oOpv&VM#8lf;Z9x12|x9}pJ@h!~O}i~Z}ARnPo8EvWx<mFy?=+@`U<e{N#V+F*9El}rZZ%8<VJXImbj2#t^h<>Z}kt{<+*?pSPwd3t+44z>*QO5n6pD3M+M!e0Sl(X&OJeCY<hp<d3Js2T^<hJh`r785jOW0TiX6@OC^K~L!ExhW1lrgcs?6s+8>VtmWzp_1_0PrJMtZRt)H3*FeWuO})6j3=DI@?=q8rf<I9h&n4fM8hm5Hq5f>W_iO}J9fCJ!h)hz%#tUqh7mhI=>f?c4>ZlAc^o2?9?SZVS4ION&#bw!l0v4((Di`k>B-+4Y_8tyy<=S%l?UYkbd5N8d$_m1cXWVKL$f*tti{70d-reFMt$SgNf-U4>smT4scyIZJ?464!)t<@CWX|aBGO8V0P#BN$)g}q@$yUVY`*t)Wtj5VxXJDa(G0D$aNM7-gsZ#WGZu;{&+5wJ>+;X!jOGPeJ}zI$(ir(w-_+A=4A&KnS$xaO7Ye&@-TaB)zAYf#fAg-FlQ_+X#=NI6W4SP(P1Xo?^D4rTwsyMK4B3x&?xp3m9V;LJq>2af5-3<OlUtMpLq+C3dgA8&y9tlniYp@^!riGrRrsN;V;It-px7L<5jX4_ddw{pDETPEeRIskvRK@|)Rb2U)9*9y)f`uBzVA!xoEW31Baj_|7)zoa3>Zj#v+0yl?n4}$nKA$$i)6*wJnU2u#wO)>p}DXT3y?>+8&u}U%3Q8@Q8rwD&NrIH#zj_^o1NjVR1&I~R9m-IrU#P^>GsG*`#<@^J(JKZ7)W03o&B+R`m0LTv(Z=kFORqjoCf`4dx9}ItVQ3b%T7AQ&c1yeS4U<w+KtU<vi2*+CAi)kFg-~Cqsg{qD<ZSi%gr?&EnXh;95PPvxoO;t0C+fT9rt6!r@$eU+bj0-^0&yCt_Q<CU1+;jz{Z<n-YrErEVdoZAbzm@uB3qUck2g@Rq}D5CPXNWEO)GrL&o`DX$|Uu`HR-Jpk7gL-*c_$MVK15W(Vfs?G?GH>WK7NA7Q*P+T60g@2Ze;6`ERbvUJ-V7m7>aCcshFS=N4h5~Mt+dcRXKY`pnc+x4^fkhPQ2Bz{x1F_^5%<VF`48)U~;U7v8=NBn7R2ha&v;i7@xbYz+^#h2p<--+~$)kKz3CY>v7LZ}0=hTg4_5(L^Fb~hTxK)6KfTLPifK@=+HQsc;9f@6lW#u!9)hoBU^rxj)8myp)THKQO-ggy;fqRylZ5LiJQAOTGfIgqss5n9PXlm|4H5erVT30wo%I_U7AVMcLBo?Jgh#U`xnoQBMXm`hk&fkh9DUh#XC9KE^cSe|Cl^4Mh2$ce-d_xsw~vKI;BWn<L9kV^ksiWk`q8eN^tX>9HY8DPF;$u0gI14W+umb#81*96AliWTcZak;(I;wHJ&<R0=ADOvNUDPiRofBu{=%4GuEl<~S+?9P>}3;cr5t77#+i}I)Kqa7oThzE|t40$_@0fmmn=jB%4C06pT!l{FjeaHg5v($oRn-&Dxr$ai;%WwBoyp8z!y?AZqw0x6X-r*Z~)+X^@`UwJ2Ai^4}DB=;Ck2%+$q^_w+)ETF<_p_q+tN<-B@Hz!H_FK?R+p$QK!Ebt6bmapMGRc3^DOp3xLj<VFSJicT*BVo`EwjNzNV{faFB|g@^|=HF#Ex@{H*sCM=D2D2fN3YI`Aq6X`q-~OvT2mQ#$L={at9Tv1@TO)Sw*b{2!K>fP|5>=n(#A5j&I)|9#ckl5bJcqb+>h>T9>h{Li;C+?Jy8HuKGzYhmWq=fI6(E6Oy7A$}{MfMII~Ub)*jP%oMQ=J7&`aiLApmLVr0VtTQW>I9Sob!$OpY2U|520NSP@z+XdLVujH)wC#~iVC4m%xe9p-^)y)IWvp%B{z!<XlH3z^U<3iypf5Z~H3lM=zFcI12@~~W3Pp{0+#xsfjD{ish;P>5q2AQD9k>%Xg|WDZK~R9?$b-uy0RT^Ypeh83KVTV*b8`4ur2?&zKrsroM<Cw;!NXQUZAc|3?lrJq*v%mQ^O5R3aE(V2cu|eWU9A&c5eq^jm6Hp@M)3ss#uF{NalxYRWkZFSl%gA}6Ox(vl#&$8+DQFOl=~>OWao0Q5}(MpB-oqi>*$3p3vLy>p&^4W84OnUeOFZQb=mT(iiuzp$W#DFD%U1`)_LeJKsNyX0@MZl4Owrj^$OK!T)z{b;1)KNIyL5A&t3JFN>+^}*~0?krWUfUfK%kc@uWTgcac-e5|9jmY~+rNR(UtWyi~mtDm0u8xG<0?$DzgtnJNb?Ei<JW>QM&xTCpw5a(tpp3V98T_aKmKfk^|I;0j|6WD0PpYB@Yz&qKAHP9Ot+^oTSvw;*=rk<BP%7<A=?lVIZ6L8GA?TWa-SFpChjfc3!y2lS20LGA#zHJ|3MEt{3UgS9wL*wcx-kOkGocVhg;t3Q$oW6^2$K9eo3RD&&JP^Y0eLgs8dcDaK)E^6czf=h&018YsV^Nu%V>rE{C#8FyIok+T?Tf2@fLfw+0POsgX*2|TX%py(uIJXUiPi~Gmp<c|-GRn*EQ;=3fI$tfFQl4b{=<oq;21;%*H=?!EBGx+L9=cXlYv=5GX1aHM)tbgQcnf#TB}et!2Q=mCB<Y*A_N*&8@JQBgxG$3@Vswa4B53e!Xx1D%3a>6E`r~va&2fjz70)4%R?x}J8uFV7GWf5MT-0kFd9f(V`>GMOH^120_npnw<Et!I&v8r~GX3VF48VQSYP>zWeJfZtOZWTJZ~0OP?I)@lEUrmVcEzi(<8xyZv)n_CPsN`RL|GotxJP9E^B3M>jpMS53=%pFB_2l@+TfK#)hknqPRS_-FNT)_QW3q6XG4k03A#usccC|g_n@Q)ss6~3Fxrt5Qg>4w68g7d2!J6JX`)ok=*gqUnUhyS6+(_bIWcq)6<l}ZLOh796r&;B9Z*{nF<gvUaJ9idD%3^?N3=&Fs*WQSLm45bny1tUrLgB(P7IWvV$>k13;k>$x{$fWYxV8ES&2_v&L^*v-IybyrOdM0@<Dslho{hP&s^6pAFKU~`H?Z&_uA4$1VfM2a)axo<Wxk2B3NXZ78AQ+Sw|Oh_AeSw&_dirKfn*#KSeK%e$H?l&nMZ)>f1LG8FRf#jWV9janX)S^4utd{!Hld=aVAF)K41lMbd#>K0T$f-yz1}RY>&zD^E$0iFJ=3?f>`x@es*^=z>7Jo>T7AU$y#U?Q%xPdBmN7H5D2#{vdt5e_*Ok1kv|{Bsvu#wD<aKCCERwB(zF6V%%~Lc9J=n8k#E@K8^G`C(D&y(ckxeT~NB(DKwMUW8h{t{woP6&-tu~5LaPM_2nC5LW2kCnixt5J+Ime|M6@TZ}gda+rX0~Sq;rOrDncb3mi~Fh$nbP3FO{Fb@z)n_{**t%~<scf3GN_t?9<jV_C{isy*gEDZ+_*hW!DaqwY0ro3D{W)QMJXPPDBbcjwKk&GRgo$?6JIq#A);q4Z<pI1(dSs38!+k;kt^>6A(f73u==H1$;eQx}kuJJehFsvT8aa($HM3J?^zI)8Kdu<$Y!L;|T&DNU%WE)dSK<bIO)C^Nx^lF6s=O;;2sRgOU?2-2Jg!>L+*{1|Ex3>P{;Sj<56q!V7+Zuv%31-N>o>~rOxp^~Ci#EjJKL}d!>;0Vn;5OEVKLWG96-VsN3)hz1Dp$<K~OeH*MPUPtEOfzPN5a?FkJv9qiwH4AyAefElOciuR_5rh1qm0T@t^ki$$t`6E&YTkvmZ`p-=AWR;fwA(Ks%(c$eQDJJsRx3Iq0*4yegiX-dH^w`s(H{w*&?_Dbho4S8w+3b-Ui}*2J*6cYWQ&^^k%o}3t70BTT>&|s63Th$R^7BQ$QgAk>Z9{2F0L0YC~EERzi!=cYx=sJ1q4RD7_YuhP@!h^+KVA=$itvKEWM<!^l8VjzKz!E&2;Ry>y9{;rOy8|HcGh=jtniYTb;$kLZ(V-)*10QE;Ostw}cBhhNAA9-4)(1P`m+!a32w2Ch?pMvGozs!$dNE+?skzO}HivUz<uoy7Zu_IlX%<x;|4<+9h3_^3L})j3m-4PA}Ce9NI`za78NyIrc^!W6{Xgj|J771s(VVVH%G(oE4!@;`v-Q1GkNEweO3v52`XcWNa@91MaY8`4&+C;+P<Ffvx3gDsWPf$?=Hjd7{RO2;Yi!oNIrT~{GgWhu9+QU<`9o~T|0>#<mglH_7gW(H;+<1PWgq+%r4o>f4l#0w>9t~u#mo@KSZM#><l1Wc*{7A?oa>*ZmF9?bpbr}Fi{rPTBiNGd9v7L@ridjpUCK%GD3Qsy$8DTD<haG+8bDjVpdWCHcklFZcCWIe{RwPFiFPIWG{#K`TCbWy%UCt!(`j1hS^l#bEUQuiXW%A`IP+8$JIYhdGQ#_$z60v$v92H`_bb#9eM`@>)g57oLLHYQ_d9hT)fTZIW#80BwejTrhy%HwFi2!9cIO3@({sr){5OA)*RQODN|W$V^%t9Xj2WzAIvg5pU9cqGG-kAf8tYBgBYfwN(ePhpoz@W6E}YdcD!tnEP0vKmL!h(bfeCs>yfJm9RINjj~ho(|{gIWfYG6eCi@i6yAQLEwG@;WE;^lE3FLl+|!TVT2W`&z>x9C@d5PM`~p9cVF=_bumqsO-v22us6HIC<EM{O1pv)T?I~+Ii)Z;QUi%R8J!V17*cF3_34uIGFIgXc!uH;ofKgkrM`HgDf5vzQ1Qr>8>?ZZ3OES`h&Y6BN+CQ3RwjF(O*(<`9CP{<f!S8d84%PFEi?E7yO)oy0?>#!PvrojJtIVU0FbumXjUahwdC@o<wJgvwG48#6Pf=!qA>SWM@NJKDFxZwbR=p6V=pUP?i_e{91(~b`&O`}u(H7G^;0#QIC2tk<fIw}_ntU5q;4J8Sb`CFPgpqSKJgueN%?COuhjvD_SsPik&7Ny+H6?}s*Xc}i7jHktQc9d<ch#^WHEGw&1mV?dJ4~usy0Z!!Qh1jK?Q_mZl$)cXn|Z!Eo*CvGQr}=6~Se7URmGgnL_3f+_8>^Xo2#qb0g)MAl?9dg3^1gzZ#3n&=MshC;&sT23d9{^cXvk7@0_pU}RJCnqo5bT?(isRau6zB}BI*GEtWV5iy<w?q#9w2wPPZ*>bB3;dHE;8K<lV12BN(1FxfyuS2la3mIgrYJeznOQHDiBPLRpv%ZrI0<TI-GUXR)sIUT<yOq`vUJGokRd!V9U<=kt<rRia;&*ca^hmX0K%RpgKrL0!MplP(&`^B?<{7KwjMgAwLf|%6j$sr!D+<jJlkjL6O3W3*qQb83sd5Z}C&=&fli6~D=K5;|8uFo%x=8p*k5QC{3{h9WqaFbKVpX4!l9>D8Dp$>LrUF$>+KsQJ1?{xHC<e_73cY321jx)Ra12uf`epW|fijZlf-%eBO91D*vc68LP2sYFhia$@+gK$Kw$jEO*@(Ohb`YBGDKa<L51yH2pmqpK8>&-+OQGkuZXY7wLn<o}6KZF%!cxE%Tm^~axqY53;!Bm)FkK8tz7x!KJb8W~DLztf<Y_`nCG?~#A;CVXOq7+XIV@qcltk47DHD1G<w&(U6e9!^4_OKnPFW@Hj%r&Ym6`LAY8>=R`Vu$}F9XLTxTfAlErOyCRF^Ff5%X*uM6YC&<ebpso_iVe<Kq_aMAISEVIpir=|L6|P2`PuWNQ2Q$Y_G_Ox_b03fPLU9D2BTU{d=$^O-y(q7}ACcAH@Wufwu)q{75R`p`(23RS|4{1a&!x}c(hwIVeDEW}x=@h~dZp*S#AfcaIjkCzO+%EO0I0L{o%Lb1PLiHKrb@k7aHtTQz28ZXzWbOF{JlALly*qD%zNVzBbkuoC1ug4e5TkG>fYYpkRAg54CeGG`3RvxrJ?EMXZz;9pE%CNMU0rnaP=EeFH>D;A_OIC`Npv%Xn)o+dE8!LveBf^I=Q9JWxII@;5QhCm6g=0$<!H|3G*#C^<(Z27RCeXdZ)O|<ANTQxfq)V>e^jx>femHS*_f#Y&l2wenbY4}dxHO6?(YMT)gNG)onQPH7WC&4PYGf?fQz4Lth42cgN99~cF*h*UvS5L~MtYbq82y~SV()4bp)Sj_O6r0qlktWeL$^;3lYpB(YBHUZBw5T{P0fv-mxpc%eL5~e;;H6~kE^!%u3+$7kC)ZrvzD<Wy6qBy+|ESwc_$Z=E9f9Bs=YDE$nfyvar<)w$&FikO*Q;$QRxv^Yhl&29|<^tScH+)-hB&s!1{#Z#O5%T@jyUk@7w71QHa@X4#6Qy%gU5pxL3cSQ*XaNp-VQ-f_dohZ}(#Gy`@XP@@bU}x4LK7A5}_$bi*2D^(B0~iNX5Hu*&VV3Cron>PsQ8lZbaLR>x*DR_I-2>D5<|#<>-jaeBSZ$z^&`t-eGqk76pRp65idHoFio+2xlf?O<CVQKn|oi?JJm>`Iny7QRQ(B-i#gI{L@O*MEWhSufxZSiqxuJ5uc-j>G*uCwCIL*M`8*WJ?X?t+>57>@>g6|9swN1fcB@fUQsT?A>kqEK9}ed(FOgn9%>G(flryeja|M%`vyjZ@(`vz<p8TVqqIFlsM-7a^7;c?dv30q+L(HzY)J4B~xI%mQPO_!nv5Kj&RmUw#fTV09P+OV43@bTB_m>lX2Z4&a2!N&1u-_cZ%i}DB;zo`+zm|z<SJ`bhGuo7YO~V8(;pEXh9a~xQG2-KduhgVu2EgEiq5M!sR~u9_GszJkBESyG2nA3@u`=9{=<A{NZc<N`W=AhpQ*bw+^tlo#B7f%KMD8lUX_1k3(B7UdZDn5%0&Yll?3jU!Oe(j%M$DQ%ojy&A49AaKy``SR(FAs6}D5{<$PkO!Yf6VfV}zHc}HYGAs8hN$&a6eI&uhI$}QG=aC8Pnnru(2|Oti*1ZrBV#ED%`E8Fy0O#<)<=ope^4m3ENJnijKw(2@OW>{oZY3MTmM1V)Q7f&)qTBL2W!+byxyM7J+(YU(^b|#iqv;`knN4N6XUI5reaj)MuRpKaxHnP?Su~eacf4(tx-LZZh)QnSTaIj1Z`*tV&YLxDfL)rVsSMVCt}NMvcj5NncNKttyw<4%nQLuYw>O&7;Bcq;DIxd!LI`Mvt>&}B?;(@ad99b%<<1X5o6FWU*e?VqCbZzC6uw}VUwN5sF@yNRY53hMWvD<jO@BHHgIJ|#M-qvq|8c?mOEAd3zhR<uz~h;3bB~_`S#Tl$e4hj|3oDM>KfGQ0A&O(NfJEC}GVJr)_m5DiN)9i*=GAe??ZnIQ13TECB~Q5_E$4_XfqG@q<V9#zkt_4h<Q;|+r#3v{FGrq7J;*H5+Z-aw<%@NeY~nkTRt*DponD-!clo*NScxSkuinRKw*2Fjxd#|((|t8`?DNnOr~6<HURg0<LY%%idh_v>#sicCrf+6pf48?5xsmBW;~PyCmC$@W{m0wJEY^euFRxPfoo^tgz^Sv>)7~su+cBk22k-GP0!Y-8(>*;1wo^(5`*KR+8$BqFJ9wWYZ1~CpAf~S(zs4CJa*e16U<%I!rD|h;Vq^LSNU*#(V(vt)pzojmQ1<Ec2E(c2J#O1HJOW#eO(ZZXjyv5J9tyfCWra@+(vMAgp0s%x7w+&PVO4`~z-m@N<0PIqA^Byn0=j`A7+CKoT_wVRI*j;;K>2q>M1%VmD-hI!o<1>TrZndns`xurtBBh{9NrDxBC~P|(Sr;^%u>CySPCflO@M7BXyVG0wG0Sv(tHY#5jb$Ndp{psA6))@@9o{s)0rNC7q@?lGHl03;P8skpXANJKQE8N&5to>dU%rrl)C=8_1D|FZ*nShtHaqBqJb~ep%4&w;V{Y?gac&O6Gtto)kCpj@($4s0^*==k;Bh)l1+!vX;^?%l8wpZ#hXvU)QW=o>u^lN)b{ZFB)J+!Q-jF@cMBHZ-+SceFy}I&AX-e~)Fz5OE1|ipcr#z$IK9z(7zkKq(Vvd?8(0!a16~~@(C@%MFS&G6?SPM~Z;UWa>BAMQd-2Pfh1Zg5#c;8wM@dJj>)zx~3I3QrlN*=M$I)p^u1uCh9&IhkGsOW<8_lX<?2vKf)%n_0S8D@aC;h58$BXUgXkG$ofN6RlNhOWq?+Zu7zGfkXMn&16X>~k~A=C%dfp<G2kUFYT+lQ0cZH#SoI_Mx+K$%bO(baYPErpNKQ7CPZ&+yL;YU~A~>N<Z8O{K2*PLF$kg$CCzn~s*m%}(Ms#BIGkPNr$(nRs=>T23h4YjxD(WW0#C@00JgCvn#Xqf(TxDUA+uzc5VoCieP`(`^z+>Dq!r+a*4o2k#l04$`m<oShvpq@pB>EIu!fW)0QKoII~jJbHF@G-aTf#q9x<ZS(nIOjJE@>+uO)^w+zKX;R%QY`F*<P0A9LuM`B^@wOIW;f||qQD2Fhp6`8Yc!30oVr)|s2-5(_6*~^2Nz|bE^KvsETRR^6tFLZ1lWa0b%sthclY@(Z%nkfKGb0d<;P^8l07J&z5+KhDc_fG%T-4)`Q3Sw9fk$Z?RoDIYUy`&IJ@NP>vmUe_59a+z*(w1;iD)SPRPgYpCkL;rkF$KA#^i>WO68w`;BSwzQSy&1qvikpZ~q%@lf4h8gT87!jE%IPBsa|5KSQH{Ydh-1%ac78rh|EMX)c=<R;hWgrTu*kq20tyr`b=D?oIc_0dlC!+v0CV?xc!|zBxF1(|u*yxYv9m%X8kYwOlF_&wH)*Zge|m=yg*+QJ(A6GW`i<yCrKJ7N`8u<b^#+`>t8?_d)w9O!WXex^;%G{RUO@sn-ZtUe9ih{xQ2d<SGM4Xny%k^$GZ7s(>3L{<d5rM#wz*RLOHANC9XwoM=g_b}0i|*God}MonhyEjoH%RWc#emkq@jstOoFQ8W@VBnC-byDnd5<+X}nj~O77-J~Qt3iy+RszEtw(G~<adY&FDiui!0p}0XDAyJI-1NA9XYPwM?AfTX<*A?49i}F3>DB(X-X~cdA<Xou_mL_8QW|2uG=S}Ps%q+K*N|{N?c+AzoW}BN~iE6B)NvXCF_zg}GR)lKfB1p-SQfVyJ?;#bUgA|5AZZ&f#<S|hJq_E<XFjQ*DY9UB52wR{4YdLjRNvVNlx;<gvVaiEACw?D!98Jp@`#|g|SD?2Og38nq$?p4b5{R&zX9yPdL~Otd<=1)e`WopB1tS6hp+Z$s@q=f`dBNoC3I~KDMP3CxO(GKBMYb9eq^^v#)PQ#N+hQH8=&Ss_o*qa;k%syo@KqQeXoy2Kh_B@x6wCm=A*IN3um1prG)jjfDR{afNdV+WmHcQ8D+-;25ZfA<#Z)B;Y#+%mQqz_JK*Esi(w~kB3}!1VaA>EZ#Lp6tXW3o19^H$m=@ElvTBSSw^NY!BRmx3}4JA{olmLh=3hQihSZ@PW`sEYSNmvZb-BRkYI>#?CdtT|jr6C5wqa@ww$a6)+sohb_<+LgIP_~xu&r?qrR_Q%Mu^vVul~+&z$e)rc1)r&|7b$scn5?a7$jk2~`3ZN<sx*$9*4C(3QI(+-4CSr1j?QDoNQGQf@EC`6)XS)_p#lyHh%6SDwM)iThXnG>>a1r{JG^jVok-pd(NZ$^T4!*X$@^LF((=N}f~EqX4b^!a3r`<OV;t%#psxvqelmceK(By0mxvOIIl;M?3s8YZnADk-Am%~uD3Pyi5*S4a!oVXL88l6klBXpU$#;v-A(UEc13$NJhW%N`!k+FOxsYATQ@MT~6Je4RoJf#B1$C<x0!iqhE__IBQ#YgZ#WvG_hKG_oN2cwXj(2Vm$d>s~>vxgqXrSl8#2ocVm@Ujc*12LsN&SPN0`Li9XdX@*Jp5GK7-0M{e0hMK`I}k_j}_wZ#Mo+PQ%R!}PgJnxRH$gtL$#@x1bzxoC!Y3tTEOWf052Unnb&ifz{qte)2&Z3v|4?E3jM=*AQ>EMeI_WzTRo%P=_mj!S3&Gtj7P1{A=4CIs@NM)6QE{8jWjr=CCYauHA?yIq`>GcNWVDX;-<hjX5|X1VWB;}azq94)dTfvsb%%#9WrEaE6LeXaDau&jdNT9Ab@ItwJFtrdqOmTV(A>fphez+Tnq5v5(o(6CS^DB7t&AZDJ<R?*rW_wurWu>^`**WZ7NqPoB9$3A)eu$pjif1rULLMYzy0&Ho77xN)`4CmDEWiE4-%i?p&K;=KsFRV|+W6A_hyIFlwZQy7{#=vR=0*;fSlknkrL-xGy+oqVk$*^c22wwW3t|rUpeRwbqPOb$jBOxq5Vc>rRebBmscU=}!|h3gNvX9^}(bz~3SIMvj|tztlwz91BnGgx&#tgQ`wfId}?jWWc!^_8^$o)NO{gjO|=3;+O!f;dB-A%e5>3$V;t;U*Q&nR4pT~2qhBr%I9))sYIa_?v%w`N4KR)gLxhGa`Q6-;fQLEgG?9;E|&D+mf3<)jB$$o3X(!2QrW9><?tExdXi4+I%22kMtm_e(Fp&|yPRC3fdGQU5F$7ipgj3=mMR+*k9gR4eS1bIztJ!bH)XxcIP~q?J5u7DCE@Ga^N%j^dYb(b6u!N9k?#bFMC(;ba-ihrtLv~>2L4Cb-tgkUc?#d4<!07ScLpTY2ZmhO^mJy<muxb!eSG!lZCdLRXPtgb>nwCPrf11?7Yo7HQ<5fAxeHQ&ray0!^19@pJ28Dnz`v~5d3k)i$c58-yLV9jj$#}O;>R}+!QSXmFnK*aS4(;02wmtF#_{Jfh>>xohT&e<^AA^7o7Enrjn_(7pQO|f2KPr~FBAk%Yoxu?o2yv%Kwe45&5keyKZ+Gd9*cBZ!+~04e7r)wc`V(<7ymq;{*%-<0Qj*lXU90Mv)sLz9?bsU1kc1@nfq?>!DgYxU$G<tdl!w3Kd<XS#l(BYT6BSnLlVCGTjtDOS%v6F@Z%0~U+xHX;kct6v1BNzwuQ@Y$GG_7IBxjdQ-2$)Dwis0{RFPVKldW#tB^+f<_8I|C(+15E|(9V9#Z*)u$iWJTL9%;{YSs{{OWZ2%imcMre*!!)!RL!!cS(=LB{EHt`ClmZW9S?l3w1%S@m;Y-EebK)&eMC?7usoCFyO~u~^MtQ1w}>6n8b&>O`~4pnw05fB&CKaC}KbMy}cUlQltR__#Z_aXq&nWn@E0%Z7+lIwMyN7qKE8nKk7HT+$yd4sLE=X?qGjcY3*>#IZ>OaFZ^3_Mf}!lTb##N$H(`rj@eB(=38Ln2I~U?(*p1U}x1>MXKoXX#Id<*by%!kv4VQkx%gD(ap*6G-YlaoM}nj+YrPLK2E0OF{)gq^?3ZAvUz>A$5o!bKiNz7CHit6Z$u~jWX3(1UPWgmj^KH1cFd+eAgz8pcX@w#d^h6~ywp^rTMhEGm&fw}G5zbi)UWGyt3Bi>en!9BZg0A9xU!EskuF&8ob92>Px^umx#!dMo&kh7bFw}nslBf=kNdk)$#ZW!J@8;74bMQMDVVKE<a{1~e`w_~y0O~53<>;sB!e&Cnz@M)!F&`iFOe;8KX~(4moi?TlkkgtgkkpU_6TmD=tjQM<j!`-p1q#5MS9UBiaYDiTOY(RS9do@CodfARrF8C&EhKno@D9u?afJ(kTeBxxt<23eK#-PeeZbAh?hRD8JDC|`I@0CE*ERCs(F2N6N2VCnH6^9(>Hsk)2o|f_IR;x)15hpe(sX{lA(aBNZArsvw`qGAKj*vpM7(|({etG4+VK&vA_XjqKPYk1i~JEd2>8J{-CAxA6oZ_(of^=5kO>d+-=Ingoh08&Akd_u`iPT|K9B6#xlW7PK3HHWIrZ4<N_#EqL$T+MHYN20e@287bdJ8gefQbBOgrh)oV4qU^>v#*1sc9sorFCkaQ<m_QlI-s#J74>DApus*t&pVM6En8L6hjv*TAfN*WeiUV59On-ZPH>sfjb{Q|BtiBqxx!#ZAhhlrzdlR&(@{WXd0XYuNNx)IS?e06=s@o7@)H%+(ScL&~(ulG*hr;-X<N81*z;)RdK@!ioaT`)e-^r#2K^P>h(dKoj$aGp-*12z&#^1y?+{Z#exZ`CSF!6A6yyRMGXc}ofL<@;t>YhG;Aohf?qnKNbRmnGALfzR$gTVW0WaawNF@{c&B_UmUP2jj=4SGNZ@r0G^qFbaYs&-~prgMJzDLaXj!3dH7*vzIEZkrT|~v4}9^C`Pr+i+@XfW?)q#z2LEZWtzt6-zv)<ES<Tks-GHVNG-HpZwoN#Yuhc`l1ytj8mEVTbIj57=ICzv;tr=;SJgf)8JxsbuFKsWO-+r+-%MeIFWcR%L22*s&EES|z3a3Oc{{!JEK?sEwf8WdoZJ|5Ve~@UK6P>;teq2J7Jhf~|FU&1OO0$<njQyFq0vdR%0nF8FV-Ug0)!-_BZ&ac%;oL^B_L6N;so(5ZPtVCX`7W<KSI`n_4lu}-Q|L)tc=9ByClDC-+S$~{>$74J#iZM_Vv26t0@WZOP`u6)xEv;x)b@SlX{SpW;dsQV_i1&iy0Ir0aRT<kYmhz5L{2ZD9|o9Y6m+X6i%8b=a?tV$^$4zVb?s|w3%i9qbS?OGrGC4JK69n9BMxGIaW3))~3OA$VUP0wnGP)9ts1n*A=MaG<{!~;JtV1DeQh5s$#_tl2^}e+yfOCH^Rqdh+;zvL!r0uQ%6_*;fcPhdxb-YcbTOUi~jVcr(Nq2EcLBNERtRGo-<IK?HE#`Aadzl?&=d&iwd>(%sM2gsAbrmGDz8blU<`6W<HNmTwYw*?_X{0_Bv}~@$jl#FK62)KKkP5=RIYrCt#zpk7`!)vmv3L><-v11mZ?$wf+OVJbd%yJQPs@F?tIV`)oX=z6Jw4oaU@Qv=?j<PS55EdC!N}dV1ZR_ADlD+1K)HSqq-@PF29Oej*pEPU8FYIDI8)6^+YpRsgXMTr&YQkP#BpifrHzZ=@{%o4c$gHH&oYGed`!L^fBZp>;gH)ua5TvmRgmVJ~kZww)?CSubwueNbdcglcwD`T5%$Y%%9A$ZU0uAmc3FQ3{gHLx&nN=`U5l7~4D1QcN;F>vgTDT2b+6Y_myK(eD_$se-r!NE{vx0n=H!dA@&t&BPH}T2#?opnX*ZUY3xRzEGY*3?!xD{G==0(6+k9*dMS|+qE%1u@{OMYhj!A#?(|K98WY0WD?~CwGP0zP1Rz@bGuNeB~=Bt<LmA>A5FEG8sCg(9)E-VLx!h6DX69Z-A&XYkq)=-0&~7l%V`9HC-$4EV)P^clJZ;J(ZX|58XJVBEP^Xrvp=u=`IPO%Ci~L7uf8<nq$YB7>V1)j6%ZLV6<_eWM!LU~uiaSFlsyGijV9blWNf4p4Vo;at|z-=ErBLpd2FD2+MgWTTc?Wb<hZmS9Fys3sac3551SYXC%tcDVNp`WeiIEKHb`n&J~<`$vv{ke0@vh>BmkcUuSh;tcWh+0Ea0U`%Bv|WR5$H@d0Y^hq*>jcAmWmhJsWm=rsM933ThSA^d_>M!nayS&UWGw5*+S>(DJuVXF4~Dt*~xtE99HxkVTWA(FdZN6)3l2hm<yCe}c2k)BDFaMo4*OK_*U^wi8rrK6!Ex5hdU?;7tN*gzwVUi~G{lg+xG1CWhXr1u)<%<iR#??!rQnli&T*#&WGe|11?xwxKKkb4Hw7k#i>Z@z2#d!;<mhYI>Slpf9yH{Y_vhT@eIom9+@PQ@fUU_3!`pMLrEkkN2l1{=RY*(|+j+2b=Ui9sN~Si%R&8?P+OqW<RF!ioYd=dheH(D*RQG54G0W4A3&|YrgD$J@J=F9~^d%z9_@5IcMrNb@0jbd2=t*D`QvV4r3a^G_p@^8mnsEG@UCig7-kjcg%RBWjn0DC01&q19;T_^soI{Qw&8~A-78EyDDSgx`uGevcNlT>d)@+o}jqQFqI^kb&nnXpo5OcXDoy~?az)8@`7!Q&<<s~NVfrVEYDtWLM$e1jI(bzx%`DD2<cJny1n#?Se=*&rni0BJkxh4(;<N>{hoU@J9Fc)rUs|kIm>aob9yOltE4IQn7E0eR;tx4t!Ldqe}{a@r{#);=rfK!@lZ^s$J2BBzoRP;Y*ZnmeK743CfG%hkk$8EXclQzPl-PpI%0V}(QxTPcWv7}^)fbnXNGhO6}wdNw=B?9mrwP!(@Pzi7lf^Iw1tn~Ai6pgL6%5K=A&I*-F42``{J%jzJL1LiHY<E_$lag8Z*>@C_w0`&~hCC=u9?uK02$sKR+Z~(ll#R36f>B^wq22+~|k8Lpt#v)6>JN$)U}86)7Th<f6#VD`6cb=l$XFI1Dy*8%5{3U=r0!{ka=qa1M<Yw)@hBAQ%+pK_t*8T5jAt7+gRLYN=ah(L}Rif1j7M5Sm^o*!IP`6f_b$a9A3RkNTFULei)rx-O9+EEmcRkcv9w;izP^HSbcXqc+^4xC<AFLMg!ZrY!#uLzU`0*O9<=6lJ8YVrOE|d&+#0Q4wddD&4lW5ZW#IOQ@trQJ9n{440OigBOxNp_szbnT#dx@lw<?K!b2Y8gjc&WG@OSrlRr+)xwSnCv|DFF)u<Opr}egomE_03ZDxR3{y#pc4X-c7YT8XmNYFXq*O)if#cFnMJ&STWudYP;wunvsC#mDX{#xF4->Yal7R*ur8USSR8)-mA;V8;Pxj}hHYREmnxB?Vk@wXyl$00M7Hb<%Js{!rn4c+8QdOF1e&(X^f3Gy{B=~IICyxElgRzd2*fZ+;8eQnX`H-xpDy#hIsfn__be!kdOCiH{YaglTXU69QqL%~nGps5fI_CwHUY1r+mf-$8%rx!9ZA|?lo}OwCbe-(&fR0hCTN4ueXg#NHq$YUD+^2UilgRZftl{|g($yM3_=^c#Qa%_k>PG%%Dpft7Gfyo9ve4mIhjUkA(B)pu^0*$*t1k7MjeA<?&aX>njD6kb*%#|Fy4IUL5fCeB(Du4(qwK0DwlZM<^Cp)<sK{WjACeWy$$BcJW2xJ3Gv+@SAbj$hom@ll^S3>?Jr&zTFs$qDe0H@fd1(F<+V9#YC)5QZZCEBHvEloscRU<l1)x<^Y<v#?%YLS!0ab|ayPb~Zo-|(28EYs!jnkk7Xb5DbylD9o;*O2JN-f0c>AM2meJw4?K<MMhP$4u2zyV0V{Tr*%i9iH~sg1tGBB{&KiE$&)zO>rwO8dvbiE*KjHHpIIR16@SME4uV?6!RaSrVN*Wsw5y0zhL+2qaTh&8-Pq>i0B#(8z!w)KvRgv7c*WN2>K$i)n5`?$PFpcnYy-HT|XK*vS!ay2}lyXG95i@?V;+RqjKZFJQifoxWSA&>g-=QW<bKo6J8JaJobnq$#z%Swspmsj0Y84JN;5`WNnDsSDAfdUa>FFV&3tfHuqPuY|vlUg<xican&hziy=y;(BoMrRYCMN<P<8ixb9UHJVHss}*8<p{5^aVq4@QM+UZ21pAnNcM^c^4zeeHtJHHJU*3apj3n*shN=+osGql<ZZEzNPY3;{<IU{dXGCQdp6qEWlcyCJs;MrBt9x!fP{C8j=E7yxC?A7B&}b<}QDblzwD(KfSzfMI^8)~@GvWV3I-Q+V5uri!@|U=yvZXbppKmJ|h)%v21JH-m2qBp;uLP_s*~jH=6W#H2>_G#(S}e=?u6(5!fN@M|O~r-m-h?I?*%E`L=><8cOK|9a(Su#SlcKKe$sBNMT16X;;`6K7(OdXro?oV36lv?V$o1kwUp@CFD#6pUMEG2jRfF%-vlSmb!(F%SABVH(?YHRZ`F|+?DjIgvc0g9L*Gfypr)T#AjkJoS`1Od+s`X-ocN)qiJcS;zP*;N*BK^DEIEe_nscFf4bh5su^!NJkc!fCs$`SHfH?4E-AhdQik2lee-B9OY?H7^L?fZ`3pCw2f(r%Gp%<EHWEPL9Aj<r5xwDfY2w#+0m52fTeuSCRp6nQGSrf#;L+()k6ooETYMqkSMj*A7VWp)pTfRF`cGq&c@qn$JGH6SoFh-ScQGm--aTQXdeha@+ZQl;di3bO=Ne5Am&=aGjL%dFlup7+E;YnCfrM=w!vrHKj}Pjnrxo>u{pooZCKhRqjg=V@)ZjyD>9HaqV%fn9_K1~Pf)J&vV~Hq&Q$_^jo2%DWL2n=)llPj8m@c3sN@*8*!GRk7{*0m40!wSwDC>C%%GLp)E0Z*EoX*H`A}YqDQXU<)g+j_phZk(PG{oNDwM)pWPXssQRPn)1D|FvY_q@MAG<+D4CsQf*byqMaRg@jMlsXgHiu^jtKxCgUAD<d*Y5nlee%cI;zFwQfJOmDccozDgW48zHPigq>F2Ki#HxTZSL4n5RI5|CPS{`~QlSx0Du9K^u3+@58w&_P&=y`$uHCBT2~oV$X+JpSQM|?tjC(IJ)_u3e2+^7x$k~m|G_q!D#QJ1sfCXO!j_1??-@N$(q3JMtC4UK(D<NvV&Kzu|?L2Bi%{4cEVPndm}AhX*Gp@vm2dma*kD7nTT~7#-5t*)?+~P%Jihu=oLPN75^0lx%X7vt|fhoBcD2~Z!cFNLxgrC^^&@#?)B2mYJghCssgh87)#F-kOYQTHYmvzO*=R(ADdMLwQY}jaK{AoWw|43H5qQ8rgh(z=)4nDqtI}zhoL(chmWjGs@ii+@K(V&XYx-CtNq(Cu}#tGvKqD%RFGSe*j$E&$G{${s8VMw3JO%va-4++*Q)*7PNed8YYo-n+nVWY*DKP}J_6U%aIGuv>-A+l-*%HkQFo;duxq{;&V}kpYtgRl&tY*j6E$1AU2?)guWt3(2Ch-bF63>MTf2lf3lXQ9y-&9LJyRFcyeBi&W@oo6n@!SocI$qWo_2C+OZj$Cd=P??wJPvpX6~k>ek47@f=@1{1ZvV(1=1{KRjKeO5iRux)}$>VXQ}Trksm<N1(^|OKuB$%Cj>F7+9BfvWV0$5FJw_HEQD>AEfcqm6g~0`EE5Qu(O)2+A>kzXE~vJpv)#C6Tf1$yb8|Et9}mpOMkCBI30ia;7Fyu5v-jiqCFD2ar9I8f8FU)cldRZ1-^}DKCF%UsW`^Zv@rWF~R1I3zGdA(d`?LE1*mSkr+=mdQ*75CUxSfd<cl`L50uP%02WYjjJjmfWsA$hf1c%H7EW6f05xTPz2)6`uy0<et(~J^iIkhj6acE>;LVPQ4oaoa62$hQ1U)zl*@^?#zR<vvWYicQ0G6-s8I`I6^PCGl?BvOKJ4ne5;=1ZCsJel1)G4@>|u9C1;63LBwh!j)R8rOGUOGmgiF}%F+7nSM9`)K<bMqlM{)-q3E8Q!kgEwoVgL;NSejlCAObK@G)m4gDgOs;Q7t5_WBAP=41%a;ghT<ha;kS6XQA2!cRQc5UXH-EAJ#i^i!%~vnYOE}dId%?yM--S$mzUC+K`W#06RAilX=sV18x^eeL<p=AmM}SUvl&9Wd5$Fy*q^_E;9O(MtL#R_%`Ew0LxsV8xZn%ymrha8SgzVtM>^hVSSUYQrNf4*`yA5RxG4P??=Y;v+?3yeZS({&#LkcQJGgZ?pToHiS)LRNkb#U6&xXI{W0_oaZz21Z+9_h2XZI3cmblHN!(2yxXqo9&l>nwJGf#+?;AZ*wruEXj|dd#*Nz<GPF3)H~;$8MYsDAON5I@U`@WP`AZZ~G0ZH~n1h2%bn4A_&~F?T08|$smc+vb)Ib)7T;R=a!$*<Mu}ukelPq!diXZqQK24{maluWbmL<0;M0Cv`R~hp_?T8Y}d2J-%6X?EV8yi$B>SGdBL#3Okd=L`mRgMKAZ`sceE<eHblt1wVU2Ii`&_!WC)NqqyJjfZFfGrhl}PSG^?)^dt<8_g*`96j?Ol1=n83NN(jwjv%_1->o1C}Go>BeA*NDnFZMGsnk3ljtyX@(_kzb|QQJW2+K-2E^3QKxD_B-O>@xT0B=eXdV=bqK;xPq-Hcwu7wJ_fMq9R7xQd)aok(<V5UjP@Q+1NYD;>9*ANnsa)$zO+Gj~y};KEr}eDP0wqv?=8P5h25yky{%7QTp@h7_3HN#8ApbZ@`AWQyRbA;Trtv>3|H4s(h8LAU28TYWzK5Dv;F^%^D&ZFk3#j@avY5NM*gEH~-nB7P|VWnk|!_)4ROPR&Cfw_-tzV7-`rCwr_uow{Op8e*wH+7xACLVj!_I!EBgP&WSs`RITE^mea`!rYpoEeaWld&CL1Z8!tOiF*lP0yRCR^w@D5loK^FNr$|12P37N}y;tM2<e9x}AiC%xYkTrFmpslZ_UY#>LPGH3L=?8Ik18UBPm4I)SLi~;3BE6dqK<UU88$&y)XOFX;GYQ&xOL5U06dz_d{17U4;)0a_=LhDIxv;(2Y0Pu&D1gsU*llkG;xAt?Q-X;SCvF}c0^i&YxKKdZ0fVjx<mv-<xjG6UX~k$<49Q-yj3g9>i)i`eIS`Ce4OY~)(+WmN_fVe@U-e`Y$KT#i!E`{I(8s|$ZL$#HggvJlu{zK2tN(4F6Q~(W>o#y%<P)@Qp9#)fcU1up3JlKy2c-LOzIZ@^BUVy%b*heQWy0~qH5k8B5{J(w2?O|8bZ;C@M}pX+a~p_JzupBF(G|hxv$8=UdH^8kR6?GT;qb8Pji2_snn`kLcN;coFQ5?DTp#uX)q&zIwY0UhIB_4BD=u?l1e9qC~%-1$uPoCpv(mu2bnfx5n+FD7O>8E1<1n?ki*?0|0Zr1d`|QaabP37hmMB@9AzeMA0s4P7B&jpBxpFOs^M7&LurZRA`GI1;L4B(B{>GuNUBU&fz!7a(r0T_SxhHQz7#PYSU045xPv+h5<ZA#^5OhJki@5?nikm@vbzOj)Kq=kOAb+j+PhB$Gm*Fv@9j~)l!X=Zh39jXklpPsI6GI<;#18+=!%$$ozFY+^Kn;;-Iw|dS8%;)ltVvzSsn7(ugdR6!d0c#?1@P;q^yY_!w{ywDYV(DreYSEv4Q^@CRi^)3CNhH(_l4K(DtOM$zK6-DVt-8YGV9bHHd_tnvy3kR_t*C{?dxTI;5gvr|>{ht$?Fsjx1KO)qsKs-qL)d6^AubgIT2u^HDRWOA&YZSKqTRmrRL*@)#CNgRxt=KJ|YqR*p3v%%&Ai#4SdS)jTn4vGH&G-^8rsBKudK8r7vq|1TF7c$;IU&XFjjY5%rtm^a4_`F?Ukq_H8{<FdH8c29*pgZaw8m}f{xtRc4BqG^zIeOB`5X6Pb`!UYs8NLGjx!S9T%@++ZsaKJK`Sc(H}ZjR8P79t!*q<djrOY1pB(-7Q*3^B-=bB67vL}*dH?I<y*=StZX<^juZ@WNz#gu-u#=1K`!|7zxy{u{Msm|@%*7+U%pkd<^n5MAP5G-}`^rv|2EJRl5;Ao?kZz;%NG;_r^w&s-`0BX0<HNlcc352myj)orOf^O_>Z+h|GU8D1&M&P_Oh&_?k0fYnVL)+SF!kPmrG{$8n)bDf$gJCh9n!U6kBI!Bz9<Rp3O@Ni{!QW24y2gs?ju%vu0nxjM%_+G7>AqDGHz?QXS;en1RvaF<^Aa(Na@j7WjX{4UC6b+YD9^nS|?zBtUuqwIWrQ9#kXojE;;uU~a)RH#}Y+r=-V7!y;Zp*P0#w8gD1}Zq#68*H7lFrZRQ0atn%)f{b$fQyl&FD7rFBT~9s_8(aw)9@Ww5B=_#E<^Tn+lb;Cc-j*ORbGmU0R96y+)+4E>&w3`H<4AN%Mc9-bc-?tr3_=3i>&i1{{FE?MGr4bF;<6hE+;uBNKslDmO+9Y`LjIyIe}O8Ffa$0cbii7FQ}_^ffs~>}@cMvJuy!jp+bjnE(|vna<)N0FyJ7r6pkPs!27IotEn}3$=(lNYaNly{?g(S~MegOaDr7rzzVHi7nFtUy!^3J}HspD_bIga%qw`CwWAq&Uf<NC<8HDH02Kiiy3Y=G-Cekpy|rLi0M+LrthE-$~Pm!3hj~`3_X<9V5Gm7orUypU~i+BEgfeHAGGtD!1?C(GsV$Ep^)P$1J7HS2ohD?2~?jEh~;0LPpMMSBo$^9PN-NQ2_>gi`UM<Xg@17RVS7V?ZCHorU(`0?d{f}&Uvv+Nu>gfhSv--xc+!v<D=MC>iFsA|SJ?vqzJL=L8nEpGoF#8voIlHE>eb{$11|+r9LZ5AhBcXeLCB|NDcuZu9<r=jdoVY1{~+CxRO4T`qNe7&lpF#pXF3mkLE>cz{S?)2NYAq1;a_eBd99Y_b^0c}b0Pw~aUrR&mlLnSMCUV2(*ou0@LKZkQnJh3dkvToX9Dq7-YFg7CF4jk3}P@NIZAPg`G^`?TkmvgFR7e%S^0`-Bq}SjX~JNN6eRDx=%+{uAx@!xrTZ+c`<C7vc<S<qkrK2dy_2@Ini)?Q`d6CHWz#H$tV~jz{2_%fur#zRmkp^Zi0KY{UYgEUJ&MK2r+;9AB<4B{c&Sw5OMrqh$H0QFO4Cv)OE|AE-J!9!Ws*#FR)(M4*_vKQa!K@pvV>=0w!72NLK^S%17rd!lF+PcMk7%`(4+oBv{cufmhfyt-od(o2E+k2%E(9{lq9kN0!+~s51$vE$gCniA6n!#C~auo8Zp}Iaxx;}A#-2UUwOyHXqSdCgRA^LW9d6nmKE_`;Ayl+h*RWqggiDPIgsx<vO|aY%gIzEtf6C&97h|v3F#V1KHdp*q8Tapw<#@YoU`GwTY?s~1c>Zy3F`CjQd-gtNsh@unHHc-m5x~yb>vMf#VPI--btMnP!vSG`B%EMM29gtwdTjon}+QZ>!~KEs7Z&>x6zSe13j-JMQQ&R9(q|?&<Z_cX-wl+C--EtGT^lpO$9I$|Kh4p);Z&hfM7q9NL|Aab2=@Y12h{L<WO>CI>5h65pT49i8L57(4eOQ*pYKs>YZCM!_dKTcWR|dTURtONg#(}I&Ufe${-JJJzBR2<5H`MBvnnqlX*lKJ|-+uWQlyRP#GZ@f*4O|A}wLYH3B!xjC6fvz1wIZ*X7#Hfg*#!8K#qCw9LN?z#erb+nPl26*+g11d$UoY#)>}kO`MzF+eWi;OW2O=u14oyt}HrmryLgP^cb*AT*=fLMF68z9b^Pkp4I=K+ag0GO9>*n$pw)7zlF$fhAKk=PXV?BNc%T9B^q*ORzz-R%%mKxd#INsz_M7Aw_9s4cZs1fSBqT)%cehfChDSVM+FIdn#IB^N#U1e~D`^^qC1h5ZYAb=!$8M45($023(H_3xy2iS0t~^zpOuyL`kGW9aBc+mtfcv5-}FQ^(T?imS!~4-MGjk{7WRz5`&-4DHU?Y%7zSfxVH?@D9He{<3+|gOG@q-2;k0>=(ZDPp&`zKR}6W6bgAi_NCsmwjX7=oD-mwWYpB}tr34j}D`-c3zbrrKj?i-|q=2qQEr9nIzW^RqT@FEHprsQHRY{f|%pAOts6}@qV!#L`9bVYN4bzO)-^7wk<lG<rrR$>~z$C+*LpYL3|DAt%2{?winEYL&FrqFc98Io#GXWh6?#SydSzpO{n+g!+7KWj^p0Knb__v}rl?5Q&zu0sL6p2b95=|3Ed6JdFmYG^Klc+$)EC3jUd7pR`49mn|%uZ5rM~#4Bh<|~G@GS@mqp;DGCIQF~z88Hg0tEs)ba|Rmg=Wl@t2l$1yyBV)Ah;F=8M!1aW$X~?MnM!nTSy8*m_gQMSqVm5Ba;4Q39^*VkTj;HdnSEjg|e}9s23*ZpUN4NC(9Wk*nvnQkqKx;*<H$2oVSILvK@u>SDuQ?RbN9YMy1?FI7X6FknE3@hWWr&Nb0^|eO$b_!!%wrRLP|I!&4BlEF}wx%ie+@SCQ3Hr8NmPOEX740I9U&QJJStauL8TTb5boE0r7fq;FQ!Bo0o>z8-yCSw+$T&Xv#v)X5=9;mp1Kg_%Xua}$q`(bK{dr&&ZcLlbG6(&abTa;t{6)whju52-B3+F6^lhea&SKDb)E+j^4RU;epRCn@^HLD9+C(!Ibx+l~s^nTr*00fj|#9Jf9kmGeqW)~&EBOA}Vp=6-uHel67F$Q#5Tj!^-Bu`Q%)+_6e{{lal0o<Wq;vzd6Rd%FYsBJV)vY)+));F{fWlgH>y=|D%gb@s1g_9m0GM3sfa>R|-~w$C<cR@cu@((56t><pvjZI;&REb_Zes)DL#V|Plgbd|OMRg0|UO&#Gn3UKhnvXk$)xB5y$?lE~InRH5(h!dP3%xS$PXuo#K`AN7D>`t(;DeHIthV^FWlkG4Tf@cx|6;r8EzM&TR6J5U*ItMGaPDr=B92zn|vGh5cm>}=v)yoUNjW5TNkCtRNl$=(_@5svzDOzb)LeulcYv-MgKj0UhsM4FKk7%UXTT?BE1e4Szw^@CKd}u9e^|UitmE}QE33~TDy}Z_3CVTsLb*)l*6W?cbxj0Gp4jV82mBw!Ypj_YEb?v2Z3exRj``dRLl#=Xp9=){W=rA?B@8{NJDC<(LjC(#5vanmW!)2SZ7V1eMeI>!yFDB*|Zb14&Xy^~@8QDI<`d0AX@ZM&cpAPh_?i!@apJ@}ui*SPi(1T@nxGoWNPG3}_A{&e1lMi*qfXE*zNs-#Fc`pn96hK{ZE8ZQEV{iqnr8=FY%iYe&{pM}QkIsJY`Cf**VR)fyAr2Tm!!S|+4UvMag+5OadFi!(<@lhHhci&o!4+e&u83y%+UdOI&|s>G*;rPSO9*!isV;?Vt!A1X^&=Y)5mOD{{yn$9HgIFOFW>dX9v-~}s7uZ2Q*W!Y4Cd9a(PiZ@rltX7-nb3+##tSQI^)b_xSdP7I0zc7&URd8n@?bT_-Tlvoke-q7!ZsNzcZn&oAsMQmlVsW*7SoOQYxQyrCxj+480d8{nygxRZ^HLnDPAwQS?=HmC8WaUcbJ_y9cD}Q~r@iGV=Yxj}<_Z<Yy8;gUln+kzxoIF08&)pwHvxVj949?_ahW{=SA{f-&jU$US@8hc)_mvt4EC*@lLB+pY^m*s7M9YW|*)10%z6d`D`3vuC4c;P<xgqRb6z%S3Xu>6lfNu$%ez&P4udU}o%bI96IN<dfRU17R|<$XnqXJUe63USPw!ecYqUH_5Jex9bQDo7eNo>8`af?EO~M53kqT*+CDobX;1^McaFvPqJ;<uWz4nlp>{%b}Ks`6r-_oRV&Nz!inadh^~aQP)CV#G${$eV8YkseWy>Z;<pdbQ!6ZLLc?YO+#@~VZJRL7QifgB?e46;Z}t>@Bfrwk4^7SpL>l17%uNi7%x5<9y-Gdn*@h7EH0L#B8-fwD8G<}cjWn*kydLq!kbz!D<Ema=HwZMC6)iXOP}vlri1!0Xg5mBHW3q|Wuz7h2mW~wxa;*!OdLyUIsrI|chARo%_cuH~*iRkRUY_xmc#7N<p7VY7JNu9cTF@zU(0x_}7EBXNqZ2V|DzrQUX|Q2NlQ(9fHoyzepb5pn+Zq{|byqytSrp<En-Ue%yodvL@`XiGOK}vxerDhb2ZGmB8K*Rum4L-3d1b9XB-Y5mP78s)U*j!3$LAYvEkOU3mE*XQeFp`)EjN*~_7|+7V)3gmJI)zhh3X>%!ZPeIX64iB^>tU9lop=v)uJLp14+ZOB6k$z6B{Z7)MZ9)xj^pQs{%Kc5gMOgH{ptEf;<r2f{KhxY8#G*t8G0#{zFs|7hg&2pq07Y?y9v4O(O}h`M!u*H;&!Uz9oFjTd;s2v8OE+bt6S?HBAX3T?8nQzG1bXZ!=1ef5UDml`K9}<rkG5nr76-+LYwFB+4a%%JO$9B*~jIWk_1_?o^H1U_HpF7)w?7HFo^~5{kSgz2ZB)fMI|HKbQ1<6F){T5Wv4jNmyG{bZX!IOKV2$|BjRN%CI@A43c_}MezJPdW{}dA4W@(f%MkD1rE*L_y9%1tM1@}u5g+WSg^3`Sj$ZGiB-l>Z_;*D8W|_HqK|wgw6u5!FOc;OrquQnMb*AI96_^cDGO6(LvkorsJ)qJ2Y~h(ZBqD<z}9p!o@U%pnTTrF`4mOpos0mzNMCuK4O&|EU3`V#2&)*n>*<+`XmKhPr?hkC6qkR;TUK9;q}8l<e8s`HrLJT`Zhf|>99(o^NM?F0_R&s70@yOlLx45iKcFNAC~{JSCL}|&Z>UQO%6R0!5qGDRCRed*YwM&dwepH!O&8s>(na)uQEe4=Beb@QZeO}*TS6X?9+}iUW=nNj(_L`lAD*em#1~x?trMM%zb}tr1LHn`IkdLmX=}I|b_=cmdqVg6{3QxabY^L1XzL19vDfF#<JZz_Nmr6cRoK4muYG3$!X+c^m82$aLRbY-Vk#MV-~B6Jf>`?QzB{|$6}g1PS>x_dX|jgaAOTZ?E3RJh4}Wq=_Cu&t^$Q=Y3R>iQrri^hcv8i*CFX*j#dLhul`w!r&Ghh{p)Esc-x#@xN`oyUVWxWL^!LcQ^|5WZJ_3pu7dRK6l+G@LSd0Dkx8AVtnr^W!_qKFCzIGf-Q=7-e7&RvO#nCY6Op>}okmlm(rU1=iKH(ydX^A87d6HW*eFb?#s{Q=->eB1`b#3meH=rBOxg5`n-ZwH(Vr;uOam054oJdEY;>8}JouFuNGfs{JYf)KOPVHnA$i$^we<c%j{~}9YD3%u|up@o_Vnk%EeVKbMddBgTPb_~Q%_L|}?TEz61#)&s6`?J2`@4`<;3=qY(0qx%j`ddZExYYph*EGT$jR&&4|h!Vs-(OwdXv8M(<!vFHJcrp3{639h$=6)rZ+$C1*Rs195&T|<l0i#$FBHLCKn;3<;5wgD{y9sRb=JL{Wza1JMuweim8`l`&~N3RjJ#XUv`UZQP!$W?Y%r>?>Q1phWp&<rZM&sK~W!y)Ejl&O}~W5=GmD(a;`T-ihM4)1IV)@RAP3V_Rr3*`m!b(@4iz?Hw~z=9CoA6o(+2t{Tca?7pIZFI~*S&6d*%h^}zo1m9zu8d_8V$T+D?!Cm0<5nmlgZom+3tz@bq)N<v2pc^4L?&~y0<SdyYhN!t)}T@25PBv09i;$D6+f;_jr)4G+HZmEVt*HR>tu7M5(DrmwHVHqPFH7wrYQBW?UV~ot4fpQstPFYYz2{G=4VPk@`7zgnX=DHytg^DWDdbzlivr0ouhKq52;1}sOW43ZJKEEuT4zC81!n(YYG{Ds~)4U=*s{P$L(ru+vrmImmym^W3K>vWZJNqkBWH9FmeR8PFq)yk+R6HK@C1)Sr;f8!nF2=V<2%x&mf<AXERZ>%`t7_{KeFpNYvIk^qK6dJOTR(v$%IE2tV*bI!^mu19kL*0!#MU++4~$A)A#kDL<TD#ti|mVOUlv;^>G0>!<uYhR{=xvNFM<jE{GR@V_vL{_+jgF9Hc(X7hlVq@ICU95)<0r#u{0kbpei~SHNGrXuh7NKi?v}*XkX5{hb9X`>f4&8lC1$<_fT3#ghVAQ=aq52-w^1)g+Z8SVaLs|S315IV(QJDwIns|JKk20VKGpV!;H1bv@S^dFyvd?U(xqXQd&KMp5Odjy}drXe-ZC-p>Me^NwM=(bb4{nby22Y;iMxT;oLn&?4;)>MPC^e;&p$d8$k{}DLHxb^L;1cy)d<h4^MO{^^vOf4O{_O<0k?Gf`X_^Tpjgqj>m{75rL!;iO-9x^DE*PCOpmWSIks0@{RPj%Lv%Cb~P9mdVEm7(uaq1Q!=@fGU#Aeqe(XX_ZdukAHof1Zt9ya&ltw!P)LP{%}GC><@KF2`T2yj$wIF+Uzm^Ts$A1@E$JARQ!iRI*_=s|prKdb+i_{oyF_D{MH4_77)%%6hWSvF0ZD}srHV%t?cn12i|hb2e_S8$ylb$@)wF+|Ioqv`&LX+>nwq7R1iYxK7vNeHuRw2RWqWXe5eV!-*v}UcZxy)DitI9Nqm<KP(F3QBkAFh>!>*Fd^CC#{z;Gohv%hnauH~vnvLjWbw6{;pq5IYSHsb&7_G)G-9`RZ-a;8B1zaRF_=abTwr3ZQ$_A8H@uw1FweIfm_cn!%?qE$6OE+fnE$IzF)`uRk{1JOFHEnB)}QTjJ8{#r>DI77O)J06q?B&R>f{Ag~sQ$;G4%3MW9JVqe}+tdm|UkvxTbo?`Yi2g;IlA>~IZ9jYktIJwP4#iiW0qy<v)5-QtohV4zmu%S?%Sg!DkT0Urn$~UWCkcIJgrY=PT%Au)CAQFGX~GtJ$00>r0-H>B=imQ(qvKDJH2%K~w$;SG@mc(iqabM-XARNoy_TK#VF?ALI@^=gg93(J*3RWczSAMK`%80hCP_Hpg!KOp8=9-l(A4`n`nt;|f<Fa;5_UNW|F<Fv6j}YSbMPJo5*15~G&JVMkRj`<PiWG&odFr@p{ZtS>eOM^eDh}fQ-k|{V*XY1Hb>+NxEV<3fLX{k_cBm5&AvLR*iVZ3Cjv^kajx~zwA=7K+FuF*Sy3Poy&tWpE=ejzVN>+;=V<#Dg~}WP1{Y~k$ae`@rI0d}e_vjv+0TcO;<-pu82$3x0v5;?w$LxH<|;!-;|gu`b^yx!BJU?pwYxT>wbvaW9o|Z$y+Qi8p|v1exyL6xfcZn`A`U=Fd?5yv=sT|~!LyK0>gkYG@18tmURU^-lF27wp1a}Ib<Er2R#5#!WDd3h%D-*a5o&mKJ*CglKwU8(*G{cuf0<d6zRbny&(%q^A?5{{!-<kp8JaMK)EH9RMlk`0*zKc>t`r|Xz?4|aQys)H7n^r6RrhHFjL}MdV6l-OcNwiOl%y`G${6cF1>34ZrEnZByX(7~Rk8l`ruYFTUO(n_E2urits+Ms>t3Lz`2kAZ(uLRi=QT^2KFL}&^5c%**D5EW8pzB^?6dm`)g(CE0x<%O0XTl5Sk$!w3CEoi<&r<T^O9;%#pZ;7B}Zxe`LH?lEA$ZFerlX(k|Qo2@q_+=%YrD_c{7fw<cI0-&BC{Bqj<Y6UO&qz@p%ge{Llj>vLxkSXkOV#1iSz&21aeL6|B~YA6wvzKyZ-R0WZ2cgCXRSH>baM(!6!FQqdK7hXi)BM)d0B4^8w-!I>m{Y)ja%bJn{el4^-~T-!CmWY!nSojY#l&Dh#LTME43UMzf|)*ImvM%!2lFaoQ#c4rH(&OEC3x{pu{8ri}zw>nKLItbNJ75+08JE3rZ-6mDVGp!5q_RW01_0b>uPoOE@&+b+y%$={RQkwM#AUE~e?i-fBdb7aK;Ctc6{8$lKzw#4jTZNA~=M4=3F$S_@&N-21x%JkCp2?f1_RI?Y(6P~0<sOh9g5RxZZ8AfuMtSp%%y>)twfq;2Q*B`*_2w+16}HiINs@tjZ5ND~q>oy<_C$UOGXCN3J1D$wZxU1_(9+KJpZvy%VMn$cVq$}-66!v&>ycCO#U_;Bvyn74&&sg(YBseu71<8p`v_-9B3on1aQjgp3E=6nVxPOS-oTg+hD8^@e%iioSs8-AvUB=-vndsX6J7&}f>@xV+xe2-XPhnT2;iVP=!;xz7B+za0p#ygL%b#W6*X<{B_c#!xj1<2=5yhAG<$KFCY~aQ!?KE@9llwz*}S}ltZgazWAO)h@0ANfQ36^hLru}Bs-Ik~bALnVb0EvD%@jf6hkb&!lln(mp_0_(H~==nC^R9MU0B)sbSrM!4<n^Fbw)4$@_7nKHd|RHys1cXBll?*WQgds53<L{umhl8cj<2p!WK?1l|<OQd+5EeIAbGYy%57Nuxu5cw1fa=6y82PpP35=ad~2!V*5D@s&3oiwM*r(#pSB<D4i0forX*$E+mUIqNB>b`qT7?k4tt$CZCk~Ju7Ln6@A)cf<v#FWwSpkBuS5O#43=`n{}C0S&O+dV_?>>^I1Ks(9B?}WrlC=g(D3i+R;2;n7yQU5g_k{;fmFQ?V7Q#jES;n7%{YJT$4`OjNEKIj*U$cTOD2k&Lp_ain1de5BLSZlH|Gu3?>$nnCt;qY`z(6rciW<Znq`)(GlpeB8$LwQ^NUxS0TSJ+;>pHpuEWI5XprOP^1_Vz;Hp{r}RB>QzS4502xu2M38&(QW$W-)F5iZh)x^`)&_utMa~DGSgYt?ybQr~SL7;(7dB`tpngQnfL&{1r?Dg{%ll1s0dNRd#+K!x#jk-0CeR~UF7^OLR$T^GqKrE5yTl#<GAE>ggbm>+z!;!R0i;jM1-`f?t^lbAfJM0WaRz9kP=6$2Pua)#0if?uD;73F^cIA4<hKT@4_LCi3WdXNi-!Y90$i`GT2Wfy>?82<RF6Q=LP6m|fKs<bG=T7qA`y8}Oz-%YW#Up;a%6~DO~Q?!-~@*N`3mj<`0*52BgM2f7;w}};kZHPSqeH|(Z65_W$ywkRZ%=2<#b4Z1J>qWtd^m*QIDwTAY2`QW($T(F@bXt8e3w^OcQOhz69~f8F5OC!)9*>DzO#G9S<yCM@94n-v?p?@+T?Dj(Bi@${Y9r<L^ZRBoddUA!e8kYe_&qR+5Zo1rQ2ET3f^`q&|3hFd+mojT-#BM2>@-37#D&w~DATR!7_taJ$xcIAQ@2VQwKP;l|K0;Xi@B1?S1?0isGQr@f{Ar7tM`95Ii>{{XtkVj&TVUtm&DjchWviyeeSBzW2m$XPfwRhWH9NTw3s2k}aJ2>dCjF}etmk8r7EtNAw;03KU3NICRmVNszYq|~aD1$0w+6k;p6qzW&5e`-CG>p>+%$s70soEk)YaIY{}#Xtm4Dn(g38Ay8YNha11SJVelB9Y@8Gz-QGa5_76jRNR{EL}&tE%buD(Nr?fH+@7=XipZ-LYF*nfkmO#Ek?$x!aM}Gp>4+#DR+~^AqR?-0DOC^X@P0M@e!**A<d5H{d{--g{5t>%BzIp#@7Ahb!W78-TF9O9A**3zxen6(J-5>pV6jxOSekUkzV-s{|X`jRakKc179W84+b_1+xfiaiXotU4+j4bG!PSx&cWdDX#5L{4Q5vk3$8+uBpwEb6O#e4dzS!68rVH66@*&BW7E1_m>7?lk)W~?9So%IGK=pKd3%i>a|}TO`I<MLnQriv8s@Njo%=Po8Yp?*K~=J^56_yOS;)~f+O+Ac=)Ty&9SrJaFIIE5T`9f(`+rhWIQj4YnhpQ^zXqx*3{(No-}C?eFXW(`GBIxHU?l2GgRz@CjWK%oBIXRp+(GxOTRQFazo?%zbZCEsZCYMTu<*8_<Ioen+N)d~_4+DQ2phw|!VyC%a9y{C&<SFYR6;uw8RAQR`s~&!G}KwOYu4=-t0YZ{p$@3vQHA*YcoMOm+1ry16=S_b8rhs+T}CzL&;_tkHO)-Np2(2r(4D&V3=W6dpf2csBrW~Y)TQ<rm)IcdNSQ^p0VTe5*vGFzZb02>u%b`&iMb543l*iRl=W$*X5GIGxaK(!l*BO*alY^Hx`%6qcLNcLwSybDGfwdWtuBeXb>Y@ziJS=rSe?(L;C$Zee!JaeUA@DQqsR{!&d~1u>gm)**&f$z7a(h)PRotwJ{-B>3uk`xhqQu2?Za+222^hQfm8$EeN+@JW*BAxGdP;L|B(Ki7sT8Ewb2qpP0WppwJNB8T95q~>B$&X09lu!*x>k-xDbO(y7aM>8eDdQTXS;kg3kK$#BqM0U>^-#gNdP94+rDHmHN*~?+DwNONrrLyAhXq;mJuqPi*~WW7^}6y^Ip?z<g#z9Ouuu4~^Vv9?)8Y%wsWmjM_q~uGc#%(CxzuO|nWmx-R?Bu)m9|g~A8Ug!1(GlpEjc9gT0~GRT6OEhMuCS5oPg|HG6JwZmFb?ep_t@3tuPY`;{|uZ~n`g=5aDjx_j57m*Bi6e#vv!1xv0t*U0xA;=wpY~M_MAWw%w1%p(nb_Zz`>r!=lr`W^0gHA5=fo!y)MoTguznPvO)xxwWHQ&!c0`3R}09$w2JQ_%+;&QEvpLQw2?&<&<k9yN1iko9sO>Ak~WZ^;hHkV6nUiOBla1+?TxM7=L;2Mfv<3vk(9I~(zZ8Fji1uHFzL;4QY<0oD@Vc3vcdM+PANN!CG28Amq^)h=aTn#k_r47BGnDSlj+dWb^uBd%7%WfOUUADvTOP1hZU<O*|{s1}CHhJr<f(Jf8n_lgUqy?=_xgoi%cs1L0pM$n02pY^r4Da|7J%Q4&Il@#_RbeMRX;&_<3!X6OPY0#99XhdQ=QMLs<{E$n+bGo7o0=W1Ei09pf0{K)L;7KDgn=UPx+(+rfnYkkoip<gfV0P)9d<u-X*w2PGz6*Fy$pS-Kls?WcrC1kz;T$Kd>A_QOB9-CPwv<!V{J$tgP}SwWxtli0Kt}X^AcDOO%3X!qu&FH2bOh(6wCl8M<#+#oi{@J)%H0cz$YcvqJxnYuHhEqP|Mb}yH9YPm+F#1wq5w3!R2x00fJ09o3oH<tH`&J(H?%Mn%(b?1@d6ry|mH6@!x#=_y}v4dCz7pvDeiik^eoo!BS&jhPZ-;#>NR_<#~{hPvs0oQ@=a#Z&}z@c&03)*gWmtl-!21Fx^3W<oyRoV=tJ-@bRx?%6)QTc+vOzFkLvidf85BaCM7R{%`K7h5-LS77ep2cbFu2uSsN##$EwE0I$bvC$q&i?}|k12JSt_d&u4Hg1RxYB%hz9w$PAtL|f<{4wYlmz}XqP3DaJ;w1*;UltXKNRhc86SBe{9_oyp4%w>4ds)F*f<IJ^W68(MMcUW6nTeEq0SDQ@3{K6#w!dz%39lOLj<Zu2~(Q{b(kN>dS+*CJUT-EwhdnbkvfJ%5Um<kf&7&=2X)f5U(uO^dHcMb|{7pH~iOkbVef)c^$kp4Rm)}sQs?qD$6>FWV9V*HWjG>KtFO*8LP61pGECi<DBX1&>5(nXM44+f5&qh>Lf|90%W29BK{J0@6vp4x01>)5`VO)T~2jEp9WW-f4kX>$8b&B9lN=S5dRe;HEWVb3m-N$KDUh=yT@P}||YTn$PWgw8@!DB3g-aMjwoCGMyBXZ=>1j`<RwMM)<Q7=d;vSYw%$)p$NuVD7{KozW$zHbEcYeQQfTtOl0Zxv^29(18;nK8kp{s+jNkq3PA^>Wok=>jdvEm#kfXT^X_^v54!NjHKLlm6QK=^amlQZiT}w_>FJpMK}#BMT>Z@ySnZxKWUcap+ye7{qRtt(5RzI)`?k;Ded6R*O})fG6$&wqie;9O9|Z%2n~iO#rLEl?7`rAw$tX_X>V0E``x-%tgh%5e-~RBp(dg&GY|XZLe*I6Q<wrzP0k(0HNAv1K$Ss%nX<ZG%4!}X3>mhwUXI1)luJ4q7Pvb!^x*vC1!3}vn7o_@gw49N@pgwGF#WVo!-7St3K2(WvgC%?TBWMuFm2}`NOKDScRDSE)v=a=w}5DNgQ4J0)Ogf9q@$x3P}REcb{wWSA6p#1TJ`&c7gZ^%57AXaG1+^HvfRZZf)rQoQBw*rvo7&U4|DuA%-yJ7EWMev8&CMs8D_jse--FzO{rvY64Bvw<8(y^%jlbwbmelCFJWUv<@ktGL0kU}#p;%Vj7XYk8=;spIJyYOwBI>JLZf-KIs^j<P$t%*AX-HN{y-qFYa<IpTKclpYg+nfAj`9f9wOEGNuh8zqQ{haf+?$6;Hc$C^!Tv)g_Q!hzd`iGe~2Lj@Yfcvy=N=nYipYl!pq8~EET0jPx>XwKe{PTy3fxJ&D3?Q6>Yj*wxt)XEr~WIW2ce}p(KY687U_1fLHMLy7hReqK3Pf)f_5vn%9Luzb)ke=eh#EXtT~qyQE<yStDr^ELbc}DPbiTEU<yef_9YVtEh)S9VX=k4IE;9O+r@?Z&O{|Gx?!MkFIqB&w(^ku_ylWXu{w>OF;_XCoMhx*JPhClEQQbYS+|PzP_>QBd^uakZ5{V2p_{N10fR|*gO$eUf)6rB`QEpfvsa-rFNjGDIN$9R4~c^yuNRQ;~{L&KFZpp;7D+?5g_irvi8K@o&(;|U_G4Qqv@L3$WFCj5d93q0{9dMgLJwvPZ5K-5te`gxc^9pkXgt;LTxJR<p^}{SY1ED4y*+v_P$)I_obiv85%#4cJL;gn_8bIsNim>^>y>GEuF0%tZGq~JX~nJ3vH21VQG82*W0#9pH-zoA4zTRn~!3;9%$%{iHg?AX8llHwBnMp&<m43K6&M-1vZf_<9n$_ChUcx-}LeOO0Ll);@V-0D)8OCFUJ>(Qd9X2<mID8GD~G^wF2z;{a=E=N9x(MJ+DaWQGe1sUNfX{4alMBcy6D;JoLh8^GRGOv5<Y?@Zn+jtu)#5w@m><<3;v2(>AqvqHVtvzB*FmB`%vYc_8)M=F8@X$9A?!MbDjW>N<}XtC*3g=kM3oN97v<G6MvN8)!4oD5^-Lw6SjI_Gyv2_X@RpHrKb7xcqG2LOMVP{4k`%K6*tWF6?@DvXE}gdwzE<S68v7X_PqQxvrOhh8$an{(?H>d++@hh8Pt&Pq1_3_B~52F4OnG(N&oZyEA)d)A!(TyK$?m#D3OfCLMFyFjzD1AavxYZMtlBgfh4OGFlHuP6|&T?aBEr<`Ou#=b6bNlY9aje@FK#5K<YTjd57=bOVqxj2GO%iOf&(X+}(@!RlVG%-%FWuuL~ytyCj!%Ti#ldf2{hSAMD5e2njbPrMXg2J09+YkCFm^zRv^N>0(VEuzPa6-;FWF)KAf3(couA7{9YD@2L+B^Oa(vUZY2FQy%gk5$<k%(z9o;aA!Jl$AGI`2a#kS}0cZ%~JRK%11NO6aol__E*bg0guu44@t>O7-OML>Xr9^MZ=gAD}QDNCXcGFQ|zc}VWyVgGQ(KH_-Z{~Z=Uv8ueJNqv0uEK+wppw5<*wZPQyJzp!KM>AM~%yu8M3^p?{lSR#S3e{y9OyRA?5y)KBHrU~A9`c_6_y5$*Ja23+lZ%doC3bBnb*c&9YnCz$}d3QfT}z^8#izRlyvw(b2p`tD(Y-)nuAp$H&?wj{|;ovB^1t!KMAblQZQX%E!+jYt(S1+n$Ahd=wp%U+g7sg7fP3agRnxNcA7MO3ss&EZ5(5W3lR{qfCZ_O2;QzcRxfi(0C>?XUM?*6_!;6&|#z1l>wA@Jk^Ebmmr7UFOZAiLXmX12puUzH9CRQ>&#CtWHsY$u05syZ0j*at|I|@1v&Rp6E(oouB(}QbjTtw(kLd%lo(AOFLO~Tfiz+3cU1Zp{G!a<~FWTP%TL;8;HTfhu5gC^bPl-Fo)r`=8JtwKvC*E$&N<LolgR_Y&PM1!uf`ZKmlfcSk%Tylu64(h~1y5rG~#BQ<-m3#=+jh#Or0n$(s0-p@FGW`ez)+CAqS@hJ?+r3}n{pG?@6v6OY#DX&%MAbP}4=CUIWrEPCC&ayCzpBB%c!mgdpwZ~izEQ^x4DiIS9?Bnq?~x(jqy255_qH;IP|i8>)0zjT#CzfU_iOFAZSb)x;Ks;k@(pM1cSQtegydZqd5DB8LvMpaAh&HbZq)s@fM-2dDbOs1%(HkD)CJZws*JDZrMUjL0A7x(Ti6PRh(k&nw|K?Y@O=9p9z`68trL6kfxM7Dk>5A|J(J-^M4I9b(@M@RYLUVFB|)!O^2*8^tl)5@tJov_9If6^7VBr0czz=1NWk%FfIuR`5czOJn8kWoD;rnd1d5e;f&S{A5Odb<^(_7i^b&2Zajj`?9A(n_n{NCY6UtR)+JUa@ewbEg)`)t9;m^XDr2=)n~ZnxX1}-a#<xUFf;5AEKRnPb67FDNax~X!ymcM^ds8#HOY|K>+55H=mymhnqMc8=p%*OU}(DRBPH{>3TOdHRV%pXA;mm_-F_(0-HQ*EOn`71{<ofBI2z1RWNfTF_yW$xU53H3La#$X*e#(%$rJtF&G;%cWx*q3rFlkZzV6N=AXIoLsj)eo#5ux>ujEFE;v(Ewf@u6vvhnp4s#hIS=Jw|HS|ZnwdK&7NlP@X<EtfKfjh@u2Za0NgJ~3wbJYzANott!Cb@60jAb5gDEVoP1t@lG9av%wrhu&M?dDbfTL4^jLfeIw{7gJl2niU#$2pQ*9rLFLgQ=2eo1a_y`PIy=eiimSzvQC%4bb|7mq?%hI6g$N%1pkn-nH{jsH+bo3j!~GVp*A{e)<I;3qi@iS*+v@DGvNV8Z+tRF9sb8?_X>z%TrN@g=vDI#8$B{VAUK)30H!xwZ(c`Avz$TvQ#-9HE)&qe>>Z}-8+gwfw`%J{8A=}l`fxxig0(x-P+@U7l?wAD5Vc=1*>{3CQXW?BAgc)3J$i9W@J-@2<9sdAYBAr+%*6a_bYb{sw)a*`*8(<C?>2>Vs`s<UkDnd?5B>geR^VS{pTopb5KTAphQ|X_a7qLma=2pr}q$=5q0S}L;yDaGE2##r9QsJH9_lWa6VeIZNalDx_XhZhR)cOzpz1iGwo(^E742HkAs!m(;~L1BI1@Y{evb1TIz%C%iG@B$(19v_Mg9g;Og6oAO2oF9JziLg<L-H&I*aU%^Qh3tvr0Wq<6GE%rFcxQXE@M`z{l`L-l7;xdMa?aF^n>o8YU3kAyA58Ot@EzO!U`iS|U11ZkryX|eXcd0>*t;@&WHERdts$oS5ir}?=U*CRQn9Yp(|xY&uEneEc;j|;;`rIYR2fz_E&mO$0i&T9*dOQL3jccnN!2%Z^KrK)|lG&G@p<y*CVVn}gb8sVNIT`!knsiUO^6x%v{c$cM*HL9Hd{=O!;Ls}l_*1_<%Q%^Ki`O__#;nfWfYab95r5=a}8_KD#+V0|Ord5gmG3EVx@ppdt`MB3&u9fW2uZ{qwnZn@kS<eQ8xb>^!a$6p~cuYtny3$`9_xs+tIZ4F74~D`66eu?>k&ZUOQDl2&8@x&w*}b5wTXQ%&Jo4-(DkC=itL8a8v;;Vacj#nnX%Xk#B3>BTKo5ae^uGpLs<9~eu1{BTXycarQr?lUa%Kx(N1>_Tb6`X$b|)gq(SC|w?{Qb2-zPmtue~cT0J1s>+;?oLOT9m@`V$pQt%k<f#y+{N=aqY+d&H&HJa^CwS`^w^$tdH{^`MFh5}GS0Hx9eU({cZ%glX{Uskq2sm#!>twM=$9nNaMFY04pe*zNZz13;1?3(wYwX%N-hvi_W){Qv^J9_z!X1sosuW?qV0q}~#H(!t5V%T}U~T^?F#QlirKxj#lKKEElc`jWivd8(PIQ%wi?cW3qJ{GO6P)Xu4wr7F4ymq+e#kG^KpHdk-Oc!0E{9cBFSx-iYQ;p!Ivl_6M>KTsK?SOX!&V_&u_Hg;;hJuCgQbap$1OoF5{qO%||TiRpp!)+x4*tiVB3gv}wp_@Y)`7`i|gteWInDAydEXc1K{O_ur!?&@Qp~|WYvVGlk;6ZF(o+*g6?1=(GAe}6Z_pm#mTf7R&tPuU7u&h|>94CFhuC~5qIv^@0!BN-WGuEpJmX_^rzf&lnOItxzUm6+g4)@o1QKVZ)aSNdeN0g{KJ`@hZ(J1yS>_3}!aZ*3_BHgm;jUxfHTuY*=Cc4YG2R{`oXu}@fl@K7HMg~-7kI(xKVxpj^FU0|xz!}LOl)mGI#OtwWI~X2a4nM4ssQ+<!$EQ}hM7CCja_C%w%#9W%{wZ9^q9cGY5LM8=V)j!%s7kAwmy*{&Lhf~_qX2GE>jl<aLC%db0!mD#bS#i{gqbfWPzkXjWD5ijBOEZKO|-26-x3u=kZAC32sO$}(<{Po_B)6>M$zqhUFS=7^rwc<Woj}#$|*{^*4qE$#Qlb=+BmV>Ne4{AmVL8Jtdy-uh>`-9s3sK;+9&>A**DV1!A_%D+Lo69X;O5q)qYdzB02M2@^d+=6WkjE&ViM_x&c|zlXJa|RT|KQxnoEcDQ&1cq#lYi{qcll-#4qZFEuf1yLUp@<9-bLXXkT45Q#d)me!t`D3IeR*gMABuF7;K-ePbX{f^;+s$$8}J$h%V=1F%ao1v-6H|;mi##s=-S_P{{)ThP8FYG8Wq@M&)NROuVFzCWo@+=FbIqV_KLg`S@t_dS{&t7}dt?W2G2jc}t0jjF*r!Ga+#Ty%xmO8nSzg>07h73Ur*%*abQ>?A=w=pYzWB;-xF&MJ*_LJk%2iGdZ$Qzmtd($yWI9Ky=hU#i}NYK+h|A&=FsQqfA_lp`W<x$-fI^UT`LHasGPXc_#LI8Ewn{1S%+tj77qBFmtuShPtuCKotX*jWBmqLqj*_ZmH|Ii#yWFx8p(`(sH@f^~YF&vuatdZ7ib}}E0sAI*&nrU*$L8B>N1bW($05kIbAo&V+0x5N~5NVnF2#F+=MG4U)1dcd2t7>Guc~Kw*EoCML?z@S^Eu|{_9gutnErLNHYy>7Y1eVEiL^bpKhMB<9u_iZC{w4*zs7V!8Q~{{WHMMChAeml6{t>+f$w0$Q!1WU)j0R$D)Ms(G;0?tq0NAG30-OizDP?jHZO5}pe(UfO$!8#<k4itIf)x0nkpeAa;me1C!`7vSFP&^+aYmj5;6C!kv?Y>*;^k=T>Kj51<0^rgJq&8F6AiJ11osEi4mW{95Q?QpbQ6AZTYyZ9As{JYDvjd9QFg4!99wh|Xc)0Hyce>}Bn~5#?dV@pt9%^O98|PHisB4_0&<FQNmY~u^xM%S*L!Tr<g8<sd=^%KG8=VK4#~|@b6ALPz^U*jQr#@F5Dq~di5!xKWI&Q;f&ohr8Up7m4=QB(QP_?&)04&Ie%B#5z<=SX$nTq!3g^JcT2`umDd>}`SzNI^D_Hxqv7Bo$<a893oY}esf#<ejU$*WU2$m`wEVP-0zC4bmrj0!n4`qpcI0b~#w3nq~hnT&ct(Y1zxIyo{s)vHxBDof)qD1t(7N!anaa<(kj(JN}=MR^oY`!3J+^Q*gFL~{yY!{H&Cv6X}L|zn;{7o0E`ZOD}KB}8{B<z<3hD*e3ycP`%0hr7AKTsvawrJ3sNWoI`Fg-(R><nhyWt<#XXVU$_1kg#)Xk}7F<Q)mnlsgMP9mVac<^Wz9D$)zFpND6MJ(gInl6o_dc!sMpVMB3Ut<h6uxGIMjxFE7gV&`m6g&Mi+mg4mDiO15Ov?HiYfR+yXhrpf`%D(PAry(El4Eo@2QCv0P#F{13i!V;0m1`gR6t@<EMfGem3!h!vr70b&VgF<>o(L`!A_+i64)=q?M6`wAhcu~X(#ZfIXCXNt(i-qU<|4k3NX=kMkWj4Yd@jgI9;cfp+`@NU_D%dH!$M|rI>msxA0UwUsZRCK;=cemvXPn!r5`h!Fy%?KkqE?FuF<0U97)!Myc+`T52weQqRmT37pe<`X_=v0bu=A!kw9h&W9;r|xu&~t)c>nwN<a)cOHHFRGN@}pt}kt?2kM95C8_AdE(g{Ad}sX!F|ui`n$K7pCkoTqymAa~)3(O*+ez>6-1V7Emx0DV?apgK*1x>*e4JBGqer*XR4iv}TF<Wo)WXV0SL0xRTy^++GU0I-CcfED8LcYeo+04K!yrVb7}qyT#{@H%L8^)s77<>&+xPJXGm{kdeomW_)z9{t<ea>E)G{CT3Q?=^^sG6+g`3&dAHeo*4`(bRFXtvZqpP=*{bq<@iAv>BMp!E7QT%mj;0Me((1~YzorwrQ(mEJkT;<i6*H!wmRY5LiGcph{d&350aG@|a1gR$DBX}so5wY7tB*aevhvd>-{3y{q>6XkE+ES-r_=cB`3Z#%Tyqp(T2+YVT-Jz=2E#S?;AIL8GoDR+s7U<MT2KZGZ3B*-Maz=lQ2()>X$<F!fT($>0?g1T7sl=q(IAe%#7KYLbY&s?tbr;(}>+D1_ZvJttWvq4Do3IqNcilm9MpvQh>0dtvd?%~-{#nL-uoY4G39U{+D#C$Nzf=p0Z3BFk_3F?t8D6<=TCHu{GtiNayiV;k7@u8tO^&B&3&t^mU$bK3PGGnLY4pIzxs*J9MR!}<*O}TGm1#8`b2F!(g|Pr85Fj=cc`;+l5)joQXxKIX(D?GwfL99p$K!$0N4LatwZ&4GKc4*R3l(~4uPwb5Qt<b!Ly)<%Y)y2_2q4Fn*Kkkllb(5E>op{WJcQ1Wl?9fdKuL+&NK6uk6X9t`lCD*8X9r*vw0bx@$qj;Cjh)~~pD_3-_D%Y;ls*2o4f``+bEfu2&2GJ7^J>}(xP2T9=ed$3)g8Ec^rksD(2a{;;1faVcsRc~JQfbg@fL^(@>J%K>3c!P8#!JX`VOy-J(E+D`++DOi9MoL*i)K!``0_H{r)fmz^R%aH}yn7CDJQ(b=-FmHGzqi+8#JQQGq)sQ!)_w%4#P);}+fw%1ziL9CzbO4%y;p3uv<7)!wV+qXQCV_$_B!Ah8AU<LLb4i%>M`4yZ7-+yju$f13#wftQi~yzbBGelsfMcpeChhDjFfH>Am=k`Bs&dWCN6jZ692%J0TisI0kf8d|_ARwhGK71w$wNr!y=SyE%v@OgVV@Rz5mzi+~NGwW|YijZF5dT+<3ucaxSS2R`ab$Dy<T4Lilr6W?8uU^P#t04&av>a+S6bjk`Jtz`vpq|9Y$!HJw!IExL*@!fVBNvkd<#KgsaQJQA@MswXKGlJuyAU6e<+9B!7=m-yPeF@YKOxy0jiOKrY$K~ovko=g98A+9`OtMpEHAZs003JT2^(i2Oj00JLw7D~HHiNB=ZT8cPGY+x*KKhOMdl%plNV4(I}LG!{Otrtqut4f7It^TH+{C#ED)_Hj?;pltgR`OYj-G!^p)$yMiVw6HbJJgW2x_C0G*}=8&w95!MJT7-3x$_(HgCOjl=+J8QWgH{`2hJGSv!=wQeNtRaroLS3gQFeINW<fA_IQ(o~E!TIQAQ=aJ)))rU&UzV){Ar-oVHS=w(|Y3gH^`*8!1NMNY4rXmhnN#LA7-mZIB(N4s=C#@A*99lEL3tbez=Oo=cKgt`mY<)dqaS`u~?=hWGE-11BR834#{-zdsZ)i0c*XY%YTvb0O_K=WKS{6jYH?*=}v)Z`cETx_SR_@8RS1gtye)fC4R7h?4!C^2bzBAX+g?MGL?}}Aw^f_HO=T(YEdy3)8tCM4Qm+h)@211LfI;>g~8-(^B<vEP|m}EPxeA<=@gnmIeTh&P|yiv9ZeW)*5@8Bqisiod%DMsb+gVE9zwQ9QFzYoDqt=7flFSDKP**Kg+&*D9Osm<vZaLqN%X!|e97l8t8OjDiQ`=%)HQc!zGVy~(+3YSHJ@-P0&5LGOwNnkyxF67T7sy<e934UBnxaL|N^Fc<OcLJWBc5_ya46kS^uIw<qUj6(90uUrC`zUQl{w6V7M%zx^=o}t^Z^;E>oqp7qq5fvyjlagDi<+1kyYrnpdTmqFz@s|1cvP7jqYEJ;G~?lo)T-DKOV`1w+usFbF@)npZO{7E&j?xxJ!$Xh%LZ*F^P~VRm5RH~lHWhMlr@M&un_Q*nl*ZDzQ(C@7i%JwwACJGS|nA?__q0)VTY^2d=Aru3WI+c`D=CRH1W3qd2h*%4Ab=R1Y{DS0OjJSn(72op=w$1qIaMzs}CVV!QXc;0eM>X4I-2C&6Ah4(>QMvcZl5gnWpfJ4A7Mxeq(7je<g(Yp2|)b2goC_hSw2@{vWHVFQ6JU@kMAmON)iZR;3l%NBg3!l0&GAHlZt&nAX@9v9U(J6rdzpndGa=_N{B7R;aESy1HuPdb)z+lKj(Ck+%IBN~2}_!Pl*9$b;1e<$tw-9D0$6USuD5d@s;gN|zq;RaIt5pO}=29s(xzr(X5+S#5wME)x+M3rI<lt_D*&OxKH-4a%SenoNhJwld7rA|Gc}DQ?pIqMEI0=rrHC7f!8hpI?V5*b+bZ`n)8+=ZGm%SRHEwL|2hG3e*!s=Fz6;U|K~640u9>nXG*JkSJM%V}okWhc4fdoJcJ@q=+%f;Rn*CP$1=p1i^*RFU~TpD1`%q3c5^N=|-I0P#hq=gBhsg&svhm)|j?X#!H$YEwKlX`C%<Cxe8u@1S1@U23XWF_SIzFMb17I%n4x&Zbu`W2zlup7Tb|1;Cb}y1uU|mqGi|hGj(GRy?=OAY!YY|DtUJlEWp5^zPFK2ho(b&w}?vZ#&9nBf{i*Fc)Hh|g@SB`6w-$>;6eMM>#ju)w%$-U1qA6O`cTiuf~uohn1z`+0>B`<xR~ifZ<bbg&}9EF<g#QGr&r<adv?nmLAHA#^{@zJTegNz@vhKVW3hCkNOTj-E6j9FKd?27)3>}*&{iQe-2!ncxXl04@z30Ioh<mo@%mGMW-Mq8FW;p?_8GX)QjIh0%+($D{JX2_)!)C1y+YQvq3-<S$T0F1$=<TXqCWH2A^oVE{o}#);##<;9Sji)5e7wceA~>{_^EEj3Lr`#TQoGHuA-ng+)|3Ft_CTP5RMhcc<v>NL1Ay?f_VkH2dj%DQPzpwF3#500)9o{q{--dW3G0EHJ{--<uM~%_;9rl=xHtBc@v*gYe;u65|Gg?Euhr8)9|%db0xru*Alrk;MGweIXqu!Nnq7Ct=VWb(D~s9u&h<8R$PL4QOM(7n=AtI6a6iK`)VRy>YJ8QNaGRL?e7e5S^7g&rmuoH9g(4V{hJwyhX;f`95*Gh4ITn5|C*y7b@_^HCjAiCgJ;e}9mrc|tDnCl5J2y=-S6wz`3DQz&gRmk%7Xx(EQorPJrf=R!k(H>xqe)+qS;HJ)g;kPYeBEp*i6J*-f#})%mBf$Gt$c5JkzuLoIGo2S*HE5cQxSA^@DsZo83;onGm_H5~aOsz3+QP-kK=%zHhY?o!Qe?RxlR6-Go@uUnyv&;Zh~OqxX9IfyENZ4!xNj^F5uO5~h;)u=}yOc6>VCy}BLu6h1kZv<OqnUksa<<m6ka>d8D{y@R@&UEm{Z6r_nL$7n;BgCytURG=gfp~~{B9Wu#gv9Y-n#Vnb744Inu(sn3gFI1pkJ;5S~T+ka_EYN@IZ!~8q!-~vlhGIfIuJ@2sb*)YmD#!=Srfe-DX^3{qfvRbkc`E?yESyGaY~hW-EtOTw1}npnmX7WdCJf?+I6G)>l+8_$HbV8vYugS35ee$`Yk<AhWgDyK1x?Bs_)IU6Z5sj<jmM<w+q36jAVy)$e(^!)npJywDt9kA?!TjIFGqk{>QBDNv3yYu4d;Me_cSIGS;^YDJuDwhJ&y%^BW!Q}mQGx!>Dw!Jsv>0>KHyZVd@v6sX-bA||2b)v<BHu*7rwc9CYXzs3;*=roP%}q5dKLN8Zb8OD8J&ry^}FK+3|(gL!(~V9$402t5rYfji4$e$5gd5{t-%AP1S5xn{~jV5?*Nc^U7hi;$D{Z>E|a22+K^U8#_F?I6a}*r(-mnXYMLE8K`&h*o)>B>W%jMYCl8=k&K1O)FfKPTI(CeN6Lm;B6;=dYj@sEYKQvZE2#7IL;AWROdz}7bdn)<S1FS=)~!oa2$Emo@by}}rHA9)q`M!anQd+@KgcnG!sP%=QPP)olBN_l7h18iHQ#Lgm8+@PPlI6a_$V)Je13EGD#+obaDa#y$?}bagS?(e{*dF5+$7za5tpc&>NbDlXTKD|HEBq44i+icCMvx(SxcfyO@SNZ+JqsRYzLOF{M(THH$fyr7oU^`ZUWVvp^fiid?9H}lnY9#EzmY4&018I&r=gSZ~*D%w+;%T9GgiuPSq6CA++&tf`K#tLV=ZMdR^Y-q$?P-q{D`<ajS!7IO8}-8T9*z-mpa%X^7z)5A+tw+o{f4ac5n=(Xul~lMat)s^d~1rd&#80P7{Z(xnei%*n^lcHv#8f+ejtC^rHJU<6L3+?<80GT=t!uqBgnl!~CqP}RrnH$q37K^R3o>hji`^aOs-qC;0H%KC9>c4RYWN3R3G-^b+^dJ1^9mp5}0gr#JU6s#@|<%U>nr}mv5(PchND9O;cz5igg*-))SquKX#{>_vBiEUj0^JrKuOEUn{o?4;A!a%Y88e<GgLLhG1>QpU=#wsYQ*f{jQy>}TWPI?2q+i5{sHEk@VX`<82iknIIqcu?kn{^0s$KM3Loax4OG!Zy}gfMfXg@qMMIIVkXF}h4%V~Te1TL$}YDQUfl&BGxU_CZ_QpoYl>LzQv)@|J!N63?YMWEOS%&BaG&kp7)2gtQR0V^?uEO8d^*14OUD<4`$khz`DW>@Id?MeA&a@JEY{1CLS`ZJfrJzERX=EvMo8;tx*Bq#dgHj%<u61=zm8nYJs8wnaXYcZf6`a1F?SVYsFVOAR%-zE<p3$|di3<R%l!mRf_|%1TttHVqm3i$IT>e}2fmS8=!_&!jAQby^z5owyZel#35;att-80=<oMzCaqttJ5|!(l4WpbRDxs`Whmm3nCjOUdS6Egh~FTSrtU6S~F)RkQ;4Sf+S9O?`ruc1C_*YWJPT3e9x((10i}vlu?F*3_IG2Et_exgQSUE66uDwgJMQ2?0MJ+<P%_4Y!7fWp9!s7-Qi)9O~Gl-S8XMBx5+Ny%;wg1wi)KdnqtMxLq4OCpRZ}I)`?6rW86v{g%;2;_j|=Xk%_fyCT;+0sIp!2`VNkq=OknyZ4DFx3L-~RaRd$Gzm&);0?wn=^w=h1dXc6yc4RGUcmQ|zDY1|!naEC)U*4|Yqny|WdZngxDXEs5+?zUgWnCzEV%N%(!*=h)b21(#gRBOU&2ya9hV8`%QU9bsB}OM0zFUzxgTsBQ9FF?<<_FO}&khM@y#p_i6RuS~-pK!Pck5Wjqe5WKKb&u(pVi8L-ywLRBEkljm?D`JMdDQHFn1&u?O%W6(ilii!9b5hho0Ntt~^=L&m?2H(9iw-k{OH2h;+F5@kklPlc%sS(KFWL_@T8a<GQ8Xx3a$6S>Q?8RgGa_Xz0z~#)LxD9#MdnnsO5wmA83<!A}kVk>q{Cj!m$4XbAnXO&&jM*T03lDA%)HF5irPd00XOoGy8XctAh}pk&(C)7>r^sEb)PR{Ivp!;JCBiGGeGuQix66H3fYm2la9wc4r$FcmeBne)`?0u=<?e%?O5$`85Ss)m-=yqlSrzMgMt%K{r%-I%1(@onS(f^b12&bEKJ$73plys@VwbDexqnXD$=-lcjZJMIjz)T}5IxiwJ`DVw+3wXpeC$QqDmOPY&p2Xzaw4N0f!4V&DiRpGWtA^BH=%YFQmj%{k9RH<+GB&e}8VrzVJqk@78)_$5n7LG$brv9Y(BoXOpS-TUS^(%=^LCKfD-H1ska0Fsa8#@4QF>J1)2s_;7>wOJg_|Vy1_UTif`hj=PrPreL>pxWZApKsg+ZJ3SBI}$)x}!|We5*~QT4_fj6G+0D(UZg-&^uw-w?E!OzC})tY;MIBuYlhJ@K+IHNln2BRx;JhlJCyOXlrTu9?K}GNNF<Q!Tb7dvH7tZo>FD&-!&d(;TGD&3l$BlQT?uys%HDX{*k+7e~{-+d~Yz#HBIh@HN8G-QWP~hW|(Ax(-<Uq1XA@a5Te@n!OKublA@tdw9#VK)6|v7H=Rto7UV>l`nq?&=lax7d#lk8MDzJzB#g7O3d?Lvw{JLR<hJz4%rZREJ|n6qP@yD%d@%aWFccI?4o3exEuG=cwf6KqIL?F7VK-b5tEQOE<1Jw$CnH6X5k6QDV75|OSh>qA@cYr%WBy~<3W=?czV?6TFqi5g8#(%;dngQyusNXr4Vu(a=w8*o2czo#tOLqk(g34s-|GvUaCKCOtts8k$R#Y1hti(41<=F|cHAbAy;+73WMlJ9Yj@YXrJh4gZ`6fBFmy~@#Mbdn=@4*UTP<A+;UV|g#wDVpaD`ZNYjXhVyAb~5JXBPX9z6-il*(~JZ5W^nnhcwN?)0Pnyy|)ULa1b4Iqmk(#(`F1KRGp60?`C`x{5crwyI;^>>TGAwx_Jklkp(K)eEGBYB!B%mwN(ta-+1?p0F#Dz#XD?_0_~8!Jq?x1O)Q=00SfK6y<;d#VSFMy63|&{qQOvs&tk8xzJ~Zl0uIUgbkNUVGGH2J&D0paqVD0Glyv6OK7`8+E^!fnK>)$&(*vYBN1k1`nNRW*#yRj6Qe4{y{PUDZ(TY~zn=S=8PRGaAxHifF-LGQ&O^W}M8_cx3T}yW5!_q9Hz}B$+3(a{STGLz3g}K1326oLS@3%^Ei!%e^r-il!x0PKI1<mI_(c^_rqt>Z%w;_uy-;>2u>12<s|2TZ(3u^=dQBSueWt~4q8y}$iUje<Q6!D9bqE#b!U+jbA=HL)9*Ay~$hBpC!}%E<`<2UZ^{MXilqZXOW>MTx^?u*epE!HUz7;&4`cj|6z0apv^Z6Lt$8Y^`x#|MbZxTQJC{{~o#E_>RSe*G{aYAWDqf#29gYmhe&UCRe@scKP_^NX^xE*%Q`ZK$#)c5f7;H6mf`^IeVapJ_RubWT(O>R|e!zdc+FA84E<<O=F3rGyj%>K6^&kDBXz?3az&)d&TZKaG{*WlW9aqK|+`YKg97f4(b_Z1a3-GZ|5d3R8y%do`G)3@uJm!@AQU&Xur`M!RQ-<24>u;9L<q2`-kOfAwKzHts@qfQpcw%b=SpzTZ7^9b}TF9lOIXkP6*bs^!7rT}b4OW*pv>!SW9^`O-DKvQA7F01F>m;m6OR4BX*UC)i-m<<=Bj&L&%AkbFJx11(s!{sf5!+!tPx&CF+8i4N>+ZX3hS9O|yrFJtEr;m>4g-%!22IAx=6z0H-KRQYfm2<{0_jXevWaMJkHU=EcK1$N1Y7L2TE{}<hNun;Y34fi)oiL-uQM^#gZ1T1AS84opESE0~DbxtEQXT$ee03(x&TNp;KyE!j*Lxh)cJ(czlDQl^2v$FN=@7=2{SC#CYy?5GHfH&=5Dt4{qXo4;C`EIES~Lm(!sF?Rngr7#59%2G=v!B!r2FB&npbC7LX(gnT_!Vkfc^kn$Sl>(EQ|x^rN6pk#*L_@>HJvs&TR>dkI>=Hor%f@sH1J*1#8Y1qLxhV!wQ=$E7xkenr=>8QdjYzf!r}cc{A*<yS{AXTfGyg1+h$jD&BC~H~1dCV&M%zJh`EDvo+Yux)U;%be`=npnI_TZjm}51Epps+QG4~EwRpSumuy)92-~K&Pb=%Y8p&>XWf9nEDQas?Q?+Ve>umkX$`_@pO3F*evTTk)mW5+-+w)-e%gIgQTFjuVMwn(aF=T`E!wyp?~TMA%?rK$Usn`y7BS={`2@yroRo->t|z^_H*m}=QWQFPz??OVOwWw8Mn~Wp9W-<_qD~$hde<$mbw)#Ql#HAWSuu`!qmdByR>5Y4SfkuR8#1GQqi^zVn~DIdT@D3?UfMDun9hJ9?8ZlX{TgpZ(LXnq8p$Ytmv`igJ>Bn)-%m`&O_{T5B$`G-={T0thp`k{bek(X1s6qke(;AmnS>VDPLfFUDgYEpOA`s8HV2pj1`=)~=qfN=z&@w)McKOWH9Ilk&hG1T?63_L4R7~%905~!VigNud(%GM^U_DUvTb`92-qmGD;xgGyh5~8?VK{7JKLhEgJ-TxUs>4SCBFO2!L(`BTCn}*vO1bC37E!G4_j!c>&=WMaa{UM{Q%h#1&uVSNe16!#nYvI>1^DUk#MS5vp3JfPnn(A8O*yr3k&Ahu<gnDcv`qiqI{>e<JY8>ifUY<tn6rp)Xm`VQao7Nj%ld+LS~c1Finuti{u=G+3SM!YJ>q<qpAeq!^;|5+}O*>mvwnGunjX~dN?OOJTclOFO6Y}^}=2I0)i!zy6O#qD^5!k&kshY6SSzoIm-<mHeQY7lBH-X0#uKX)J7&a*rnS%1NUHbKGe-`YOT{h{L9w+FR4vR3xRdi{MCQ3BLAyV-;>CSsry~C-6dZIub6wqGa~pIA2Z7JoNYu=Uac9@AcjnN;AbeJEPCqji_XWVr~47EUU=@;p0apV>%)Fn%YEdjlO|^0v_G_&x>nZU$+izt3g5I*I=Y>^HgMbyEg2ai7Ioj7K8%0xFudJ4NBp>nUi-LQv7y6uvyk~ZWgQCGxuK}d8cn=drf?Dgw5CJv+y!p4(5PWwm@BwTO_QgJO&z~xVa}p(j4*uv7<v?C##^%MLdlF}RI}0!-}Z;U;Y}O4)NnM$g(SFrgo{O6Ixt6OK9PqL4|?p9k;=ArBMbClYm{R<%*k|7&bH4KUbd9-4(GsZICG2Wb}MW7)^nbbKe6%I<#^Wja3cv#=Uu05H0t5ZZ75>8*bgy9Tk!pEf!+!qztoY1GX`=Nj$^gtG6=2eu0gtx>&(W8`fWJTiD@V6dn@5$i1dS?gwm;b+bqb_hoe}59`9Jm%j}v={M*$<L(5DG_xsD^@KmsVm}TjGXq4fEW<w9_Q(;KFWo&)7Ar!YY1bR@lob>@`+qEV2AXsxJYef(K5(c+-V~D-dyb8PQd9`gVWeu!QeYvu0V4O0+2=66L8zr@icM?`(W-H`GCQv8g?XxlV=yuYbd0&geExhjU3$CXUNgl}o<FnoXVi;l9&~hYATNCw9PFMy@RmPV7UrT%jn}(T9d7@$K4BTV@_6+F>ZStUszl$6Km<R2c8UG`-^>v@Fc=dU_fkLky<!0j=So?!6?6kUs(U!I~%ci4Gx5IkQ0A5Iue`Kdwwmo`}PP!&+pNc18O_weQuKO~~<TW&e4TlN{nat;+dF8Q)Sg}=gfsxF4_Rk=(DY-uyJDH5!b4T+H4MdkP&2C+uUHHs}A2=hm^m6YNR_fujAx2^!2K7NOr-t72n>#Zk<!m$Pyjya|8qZ3s+2&V@a(DXW)v~>C>^zstJH@!Njq{iNKsqb?%c{9C(xOi1bZHUmo~l7PwdXaqJki`As-!ny$Lq%@MT0M&>LxZjRAtD>hQ`6mAPoS1#Xb|3L2ZSY{V52$z@90R444PiyQbYer3`+UqH&z<Fx7u>0P3rnbh1!;&(6sv4So{Nt*jl~`9q$5G|w%v0{4&@GqLPV1;QbE=d6gxytZw?@$i<+S7IAO?_W#X_|p^9>REe%znw%~=gi{XjXjvAN5(GfY6Mn3QC)voJS0yK6m%Wns>-DIS4V}H0%If}^P*<6c-%*$DI#!nGsH-md*2smihLiA6XU5T9OAu0u33l;rO{J-dtF5+^5aJP7GToWmiZdh@urL}1?fg51)UCXD-o+tc>1vob$s@=Tgvs36e+|)ndnlk%tN5Eu-Eg(a&I;OBEIh~G~&vP`hRtOX42ZP|3bg?2uUDIfsCLHIkP;~_;&H3wqKEP+DK|ML6}BH1vH#kf21lg8eBTELxy*w!R#YTcA<3Be)C>3!jLE2rNKO8??d^`C#AOL6TV<r3fdzeoKy9*(b3+UQP&L_9lLysb{`k>CQa*{qvONg=%{yc(%b19?by)(fcTx!<d|U!TT$*Kjx)oM;ANDxAVIkgHEa1iSbCXK?=NkEY>rleZC-isqXY$8>L4ZmLMbiO8UjgyE~=#xZU8+Zod?nriKYdp!N(epQn+2zq%>HPM~h@^!QWTI?sSj+8(Rz?c4+VlLoaY<Yc(1?3*WZpkuhs&d2DJVC1*m4Fz>q|lYQpFC^=vK9DUZl_vH4HS?4&I5b493O0GsmsKD|Pi&WY!yC)3hz|Qp32t@HVr+eam9bnPy>D^}0LqqZMSc7Ztc3(O`amJYNEXyQXjb1;(NM9VxVoB;~{ap&tYUX9M<0q?puOpO@I0~5`Dr_{FE<uQdDWd3Hu<;2BU6Hm<$iM|oT?Q4P;>{jj#_`aT1e#34_Wt}`>dzRHhd!Y;b_eCNC$AN=;EYU=*rgN=TPV|l>;lZi(cgG*G%V}_Z+t{l(Pnb=5#@qx;ZjNTiIP5cUsdy(oG}W4H4))pH0k?1iWZ4*P@~Dv-C?TwlZjyS;)P|zQ)n3tzI{6$8W>%R_~~ya9{~7h`J@n)MrH-nkmt^b1%pW`34s0X6+5-=r4vQ5z;k#+1|?fFCALbRe*1;bfCl1^I~;EXXGgAt(t^dQ7`Cy^U4CrgP!v=ME*M!8Ek1$VqR=6~i@GHtW`HRr>n+7zD?SlPbp!jQg7}HHccURy_PXVdh`EXQG-n(I2f?N{0?(pu?P!Ub-Y}vCN<4`si`nVnw+NkptyIX?eq3RsqsALGbRUel4I;l~BKF)rVq{#tI?AkC2mfSmS68S#_jR(CqH~juD4?uF=vqn;YBWESL5qb*W>AE-hIHhpm5~=s?TF#W@w=laXg>Pz3~XHH3g>&CaA<=yH1m55BAwom`8|R8(K%j`4OpcKxRiV9=1b?#q{?Q_z09DJ+!e)`(bY9(TBldMpH{{ClMvbhkIn*aB!>)@I41BjjSwrarfQz|gI3=D_^9-#c7`NK%_@&-n2ZVUio;G-k}0+;3{V!!*gsjb7b2TFY$_qUAZTF$X2a4e1SjYFD|>=T+P~R%GBArQJG$<9QiQ&9?ZpADb#M5xiHh<yO=vgs;&?WklgFY**Y%WdZRHSK4*u4crCNP(18<T1k`j(~Tz1bLki%Es@+Bv^7J$;3)|M@-G&|hRLYWRg4;%A-mNu^G^PIk&Xh$Ps6gebN2{Ha&eOD)w0S$IOkZl8S#gg4RI_E5y1WVgm-uIY~=DV`cj(f+G{0?O787{Wy$&n<IZ5Rf7f*zFp%tKg5SK2N6LXhw-R*dypOIdj}xz!)KNY$|I0QU@F^GyIO!}a^A19c3l>rJp|*6<V=OkVjUZ^*!Ix=E4b%-??cxe4LvY=?%*h;UB>Xd*zV)I+KY)}rJtC`2zUfi5mIm|Nq9b$qu2KOpJXb-auhHaQ@tP$-Tt0PIBB5qbyd9UV>3Q7}4CaAf!A4p-j?hfG$q3BblZQxX+HBZ2n|90mf=hSsuC0R-v>qKnYD2h}Ctj^RhxBlfD$><d*ctYu<0zh*_)_NJ*JTx&LLYdbQof2COs`~M{g<>5rOq%}n%4Adfmz8KII<<drI3K+@XO5^i0&218=^gTEfpx%^JV&6W@X&9*zi)uPH4s)gKm$XiU#sz_ZjIMlc0B9+W>QDYl^5Xv!_9n@3BwLr}IJgQQ#XrbEJntLHNr3=JA_&0o;9xs5GdCmrp>h0Z7yw7LfST13Dn&|iSW?rRy`9tsY76z9bJfhvL8jCo5L7jFcQZ9@uHJj@Ik;Y{bYUexjXEG$Wde^eRQ}!YrxyNcc#6UMlEs3A{7)?wSL`yEK&!)>BRwz@g;J}+KT$L<fot*jMy{Io$-Q_3BIsp;d2iw#CpWtd>KW?X3ujFo_<}%2-+=zY2Ehd78z&Rh-dK~R+)ANm6vefhWc}-;L-95s-2izim+zfrR`ZXK?N`WFw~s%iV+$NxNTXbzyDaZsuOHf&JBF86H#+G?RK-`$0!rFpL9wTPzg)M3d<70x#354@C%c3MAXFIjsFwk^hB=MGmA)o~C4khcLX#E1kpgwFU+0h8z30W{3h4RG)^3UE3uPvku2&oUXj^UysrYminyUzPYMr<_-_S1*ikZs3Bs_Ju4mpQP2OzQmVF^$^$;Sv(>dxr=d!=ve2Xh#GdX+y1DaCSgnVS^G(6Ptd4m8m==p5L7sBAKf3p$?NuHkz2aSL1C!<Dg@{fg^p;EP+CnLS~$w<@))tRcA$2K$k_uYI}6I<hQ}@Q#RwyJvoII#o&yI66gsAd4ttZwd5wEGM^0jVjCScjOMbO>@3KkiExtQr`WUtsJ)-YYHJ}E)4Z77k<Mftud_FA0dZGR2;x~$J-a_&1+@!1_y~SN$D!_U;AwKl1@EQWUk$1iKZWXoF~nlx_KMBC&#PS-7S`i{?s35I$Qf8)=C$DvXwKRp?`HTfYn0_8<EN)-}O}E!2602fufC0xryZ@)!i#8pwC;7ji(y;=aJ&^eQ%({qR_9VOFz=3+zAld3vg<{waLnT!<XtB$y23wHkzc`>`CZS7;F39X;kGMi;$(KdN4vHOdlHo+=Z@Pe^>Bdd}oyY^O%><GKfnx#@*e2KJu2B>THc9iJCYN0`cCY+FX=qJ*SkU<_Ne7WDGg%eSaR?6k&@34%<;(^r}1X>~%87-UUX>LooAHb>$WttzOq~kS>WI@CBB&8vDy0V_MSnT6XTfD}`-q3BR{!nK#lcx<95Ax;3Phh7~<k%tI~KNRlMr_6uE<zJKC=CBZ+ecZd<`p^=DqXQa@v4KAS%MB8lyssjE<!q-w*;S;2jWs$YwyYR7PW6jNEM`q49Z;gx}k=?J?o;F?glbYE^>kRg#DN%XrRc&##j@+A`N4aT|;6QP|+dff^)6HVLT|Qo!SQ~;Fb>zdvBB)n*u-xTZCjzEOmG6={y7c0z5mR^5Ms>sk)0cjot3rHi<`y7q(}3QR<}gA*+Bnr?2cjOnDYu!%D;!nhSzLp%A3Lj&!*Up?Y+q`GIkp6!y15P17p;uel@pIhYD(*iQKw`qdvP;=_oHNnF1JL5)z!8O!OgDjVq42yyj%HA;BL`3NjJ|1f)>!H7Yh&P#=`df6Vz5{IAxC{(@qg0*Eu<RI^4%*$_tykPbsPO-AXE1N+N?X@q_Q!Yx7fJmI1)@Y^y(Q^3w;N*H7nR;F9Dwk;f%_YDflfth+_vqsP563Ldt-o(-v|B4iZ0m1oLRDJ7sB;tH?4(yxncqUX{k12z%$*HH7Rx6dbF!;>i*ZPO@p-mzW(xIndvP)T22@$Bi!j~gK~;d)9IC}?mX55-)ICbtQ1Ef{m&x1suEH4_eF9`jF5X~i{zb<cFEq|iuh{hXzy6t={k6ijLj&|FXOTwWq4S#tu-++EMso!eVA**uVCsMnq&*Rx5Th6Q-)nebc-P{M{VlvP{oR%Il3=!Fz}vS)h&aIilXr`$NHBr|z;iceV}`6Zb{RsiSGsjLVV-McvXlmaM1b-(6?BSFNqG837KGsm`4U;8>Nw=OazYvHS0$fMS!g{iL2VAUc&(xZ-xC{}<_lJ^b4#;ZtmLn_mfjDo83W=0wzsjLb0S~CD@huDPW#VD6M2XQ+&sWKGbK{X9?PNt(2UR$iub=wwf0Nyk8Bs_V+Frjd4jm$6fhMi5hd7^$_L)VojkCq{d%|Ql8Bwn)Glo1;n)K#7)+9<aS3Y~G{de~N{9QJNfm)bVhMG=mLXnVSsy$jrcksC+ifU6wBDSGMW7QC3WdW`$&Y0|N>C?`>7dy?*0Gi@Mj87YXMYdT%;tini4H*r;;L54ESRU<vYM7Dx^J@rUBbsL20(AeF2wG`l5bnUK*%$KZ8#dQSPeIBEHtJCg)8KhmD@_l4|7zjzxo0?quOKA<nlX0AKO5uicv7GrC?;=16`=m-~)IjBvm&zAk!iBF10u$Nhqg^TLy2>txw%3f<#c14IOiLO|O%YX}^pb$&kl-e+e4#|C-Z>`)Ec88vO{7M|6G0R!`<jYe5;cHvM#J3YO1W2kiTIH!vJ};{vMHl22T8K_KAy>4ymXI!Ym8@H@ue&7liMMDHI?i9TI4OCrQ+3=0+kpWTpz@6K(Is|K+U(X%g3HT-#95*Qg@YxXlX;aL^F3obDU?7o!_C|`>$HP@W2gp#=!`(qS%|qo6AR(ac^RAD@A{z-@&!C+E%y}q_|vZvF^NmTx;7>`keGOj|D{1z-7gPR;Z`onUeI{$55+!>BS%!DTZhn1PXEdretaz=Im8jhp3x~uQ_gFYY)&)Ajk~_j-3EzC>;IDcPK>QF3o7712~+9xyaB<hz#KeLm;{;C9bA;3h_QdLo-f>l2l+>A^nTwB4z`*q<ulBOwwM7Y;8m)C>vX;WbfV*est&(2s9NUNx~2TxC3`&rroBz{ujp|zJ21Shjt3XCZ^r6^!4@K^HK7L6>@1wfw#~BT$#?b`z_b`R3sHiMQk(XrIL`Yyf8)!83<T?ERFX&(%ANVr`JolHcIIsiR*9`0#L?#QF-}@U#dUp$7dho05(><FN&T2=YRd*8AiM;<z26AizjE9BcLQ};=%D+bXPvq2gzR?YiF|77*{@j>?+lDJaWxyDT%{6afp4*ce}bu$=f=hP=pp{wR0pcyhvrNWEiSmNy1Pu$>u2UlJwuqw|^C8me>WO)Y*$rK;Cx^4_6Q4kXGtzl0t)c^ZVX9wsU2tQ<b*uj@XMs1a>)u3_#y<pS8Ua?8#B*bSu`$!fWk4BmTwP8p|dx?=O;e`DEgD7u@C3mPA!Hayy1cA&t;&ax*@r3FYHNXLoh?=b7_xdClr}YhV;+cT^k6P-!$JYD#t-m;;9c{q957cKh^%6|#udRVGF9YbB0VXtn~q;b;!>743n1NMxMp2T?xc`etRoB@7ANFum7@Y^T{hbF%xqK|W-QzgG{5n<D*m>VerfidWV%XNSYJlSNIME;GTRRIWXw7WEy=986z+jk8M1;wYZGe6tQ7s?y8%Lw4WnIzHS{^SxH(gtN;}U7jt-JLX0AhQ6P2%Sk9xRdsj2$cY~*9wsSbrauS3VHCDC(l~Fc`eMBdc2xNSO7VS?q$pY*7hd}DAn5Sa=5TbcL7=SCo;L@EZcU*^rf;;d>%H)Fkc0aG2f`f=#T1PMzAXj>U)#}SjS1uRm#T~F5cV8I@hYYG$9azRJGLmUK&`ft>uk5BQy5P;ire6~VBHw!er1qVY#Nc3k?V}=YT3_kNC^xB$vfx6kDX5?j*Hr+hVMXk_f%^KD|lAQ@?NZ!xN4qUrO+nGMWJnO^|{6U?*v-K*p<P1%wqGLg=vTGW`Y&fOvbD&a0>MGgDYiHH#f~fCpuDU%Vag>vQ#jMa?4`r<Sk-pCFe#6z$q(~%BvmtAR-y<g(JD^n6wr8yiWBzpeIq)ju0%ROF^o6xqT@ew_}|s#_3{h289=UmTF_?>FgoU$0FYObXTi&iwZb3SvM+K@-n%utr_3dQta9!qe&!I!RJ)D;it=n=~s7N!!o*R1vNVNO_&AAjZD+Y?HGw(VRyEV(~O98BRlntKx=lBGH%$P>#NCAK@ZMaH3?@s#2SFkN(2#*Fi*wbv)#t=M~n^FX0S8+Ch$YQl=N=g=WOhFw2>}Zayl(U<81I%>kDok{zKySgXJW>pVtmc7^s^b(1EMB*%gYcFdE&he=L7=?r;D6m-3J$)Z|7HO<}2&Qh;mN_SvgvlVy5EpUOOXC0$3duG9as8?P+2DH2)QPz=F{ekwA-LxGzaBGfR<#bZMt1SAX;xKgg+G>F2-5{wq2CM+yiL>yN!D@SC&!cqu%s{H3O89l7xg|oVAVMCANQ7UhMDdB`skXZFqCVFo2kkjkBh{zOl%c-JX;d=@d*A>4~5gLtJ*MFAxoGH?w>(@RK!rd|$rp~=i(K4||yCSJarw`nOe6?gIqwEk&PX;I?K=qAl9sPOX@72$#%a7IzmxhnTr|7}-S_DcsRz~M_LylO~cXC_&S$Ac(ZvK5${@vN|AHq*On5407UO8!)G!)ZjP!KC}>K?WUPyc+Fe&W8g)^TPWcT|YOkqimv>9{6{cDjSA^1I8-sjI)E(b9?}`ZwFXfs9iJ9ROTmI)VirkbsXFj<CDVtmL+EnjWJcgLI8q0LQ3KA$V4aQA&zPV>E;S2Fwtflz&w0NJO0BmCCx(sF}?s(n~@@3A<bzS0wb4?mrz&kf`N8pyvkA1GtZY&ApJqBGML!5I_OvIdn3Ee2F3wi{c30p@Qj;>5{>T0O#aHoM1VOF{s}{9S%yJY)a-kARVT+4iVF=gjb5Snbn{~REdOT)Ss}cNuyy1mSd<1!N?;6E#esn|H}RhRANci^bDysc<w7;Rj_mL{DppDhJqWbw|&FB0+P!$?Lpq-PVaL}LNtl<qo}pO9rCciE7(RkZ{beDm$NLT_J+<I7b{YVNTMU8#{9+F1UWD(IW<)*<8;Zg0vUsdyh5Txy2+}8-IW}qasm+!5IMqcOC3^4X3fn^HGv4Z==C;3AhA;YCd?mP0a$!6dVxnClp~pW8R168v^49Gc4DVQ5CN(zv<inxXo5{wB0<DLm+kNTyvOm95JZutH%t8O4rp1{!1dLio%@agw4Cvm%eq0(TZjk2A?-;T$1&oAPC6~Eno*ncF+*rFOJB0#;~A9o=Yy8MYiEKg#P#t)!1VXz{q?Fk?6ul8iqG|y>DseQaD<<ig{52`t0h*%3)8<+B-|I?Un$BX?%0+2wkC?dtd>j6rQL@shZMJ5rDfr-ENfkFUQf?6dU>7Q1#PJJAQwAl=N7ymLWNhla8O~jys=#IT5&i_NB9TVmyZx<$c|SY^=f%v`-z1JSH)&km-ZPoEcM~}{4+T|mt#wlc|E-po@0yX3tV$-yO->aD{C#_B^pP?ahU&El*%TileLCN$LSa%UUZ{-&N*MQAFPeno$qZ<6QqH)9_jF{b|73WSnZI)Jw5(`yn}%V+te9X=yd!hbs=TPYMssQUeFkAB%%YGt2@5>mv99Sl3Ev)fp6*R@>$Y@$xfb@J%z^!s6&N@zi`8BB=fnhzUl<Z7v7V8Q~Q{Z#Q4J5tyAj_?Xca?z;#B7EGuAt?MPkd(dME*ZQJ4##djUn51xyjO;*ac;mAvd#?`GRP64;AA4NQJb>?ll8DY>$KheMcJNsJ)UEGx>XjaQ(|NH+oi{>AJUs7*g^Nuz*L)P5L2I|c+Fgy*tCd=JSC~B^pE8yG!a!x;jf+aOKi;H(w3Kp!cE<zrg&OUHLPoh>D5nG%O1Lq@~7R4D#RTTc0Pl+6AYFkbbTY(kOuql)ek~)mtEftW#Z4TwEy!p&Gwc3G39kSG6Phc>YS2#^HzNP9l@sF)?rW*Q5Gp}to1_{(Sh6UEU&{e|IO`~<$rl4W*pX!K6{k84M!8i&8hw9VOXy68S>X8O$QVyjHp!$39e#s4%`TG+?4hKYk)1yN5WVpI1L{hN8D9QzddM3{YGHC+WiI9zdC%8Bp)mV}7)!nC6wff^PStD4&iZz0fn9AJ_i+1vHq0BgR*~{+0_ew$9&|qzX-BN(b_)zH%fp!z(K`(_=t*#^t=IjR*Be+XPXpr4OXbUmTNEse0*?5JC)k`@fldH-D_>T^g0~g1)>+CnDF3o%${KQJg3<Amyb`WkiwWyrsUQB&FOYPn;Iuk5^>Lt*@YUtSp0Is1T8nL25-X=&u4_?4*f`B15+cJY6n#GU9L{F}=>6jP8bYOSIEw1~(QId85)8>$^Fz71)$b}+K)RL&|E0LQjC<^XP2@M9<pLS4EiONyf3?Aj}lx~6(BGIAz9$MLosR$?%!Zf4QC=OAW8iN^r*0GG|k*p=oPq~bW98-n)$jM;JkwhGT9C_F@U^~DcJ4PQD&P;qj(0&8i!tsPh6srlbT0G#$v(qsHv1R6vKwv`2XShlSRRW`EaEwd8RRXfPbkNPv6h-2oTRvwfdted3eFeA;A1<<<dCB>L-<Xy#`LaTaLtlut&Bq%?sfeA=Ov%xW7D#QZU&@b+t65yUAr_>p?!53@NniI)@8==`(HejDZ&F9_v6f9^{p?+9>NQI{ERvzI4L)ZMCN|6ZrwwX_dAW9~4sV<>zdm=0V`BqgxAE=RXscM_1*ek52F-=0vbk7P&hD<mn>u-wct(RTH=JKZQz`Z4luk^zwEOB;DghWOY#70;RTQlz5mMCcU9SV2Ac>{OnrVL5p;SdpGCKyNG6Hl2X@|K`8?`z^Ly_zr`IdIVkz>)(W&y}qvozxA)v~#r)~b)*t}?5m{`0B5LW0}6B1FWuI1<O2&vEfCHtPPQuF+FQof#-x$Ku77C<dxjk<Ly4Tv8LQ^6XyFW2A@Ed3BS*#{5n_akWZ;XBn+j+|+z)*(mOy6(AxwJ8+$R-W4IFalEd-gI^g#FMj=RcB*8?D+~?`%~0YEl@g~($CrHF$e&y%_n+h-DL&V{R`UPCm%1aMeuTg{bqzHgs7>x#Q9)8HGQo&Sv&G=l+^}W2&%3U~f+1!^u<1gZ2L~SA<}#rid-494Yv6I>h3?rS&2VR3!=fxi!bR!6-cK^^MQhHkxSO3AyslO?*<*>DMn?Dg0$WP39oe0wd+A@RU~v>gYyGeF7A6cci1lNP0xWXtB{u)Er%1q>w<Ww<E0_$Fz3_$0N6RhY5y@Nz#Bm%zZpnS)X~J3FuLPrsi}>d)=rD3N@;W#Nx1xFjPb^fX)>{y6&>%hKFqoyhqyNd%DOn0d^aih5HF^@oQZ)rd1>ANv^lS~_H55)LY&t>P1t6mG8#m;@4=Y2|FksgKms5EikO$x4+SC1EeQEI~&YYzXFY6$~ZpZXS^4_a{xxUhl4y&{p-d?Q4JFm4~CFWaa_bM$x<mfp+1Anf^m?3L?!?!E~`I>Hb-=y+|>lrFcd);-cp#ua6hyMIG>7dK4q$)W$K&xsr-zgeWOG%A9x9&K<8NMm7H>j|(lU%Wdc%@bKAe`X_fe=s^efND9k<XFm`#tu<&miG!;+Eyz&g(3xMF|PR*%vy*;__LGm{~gep<RUcHM<C_-30~Dw|W#0j5_eaFs1@8(1uLD)CnS1;9cyeXH6v*2q*hA3v+TNqw&;xQTy_MI#pafS}5}<7<hUH;fOYr!((ujK_(^HKAcEUP~$e0?lO=;)?W~}MJC>S7)K%ACS?dUfTg?{@c-a4L8=Ps?NUO}n4<WXq!En^7IU2?z_GpbOQh|-Uc3!*(aEOv_2d1@>J}jx;WM~!kNqO<JzCY<7T(U*XJbKrc>be9oG#ROlu?^2r4gcU+@i3Y5n3(;io&Q7*acUMBT@s_Ck~A4@+4|v#z7mdL`fh@gq>ko(likpIRV^(oofTs5lAw|gStf1yF}!g_y-I}%45V4E0)z#2Z#xo+@vbxBayZ*wN4ON#>B(5Ms^v_EiJhSTjn$wqY*@Y7BMWWk|}O5{4ul17>S-7e;H(PIe|!!v2<!zrZhyRa&S*4vkBNlyiR<m>h<Kc!VN_-C@S!hx#>xNd(6ZgDs+S9_INVNg<;d<%*2&G;Q@GcP}|rQK7-eB3J*J3X(e<eV?@U#Jk4#P4XwP4kyNqK{*eH*xI;KF;{?QH?8%*k3oLU+bWi$~B*x)U11mw$VhFE|xMOe{5wRzc9{TlC0YFw~y!azLOkMG;qieytmC?r=V%{UcxWtJ9(EyYkM9E54e3Yul1BI{@)G8vj$Yk+-oH+qX%4VIxijS?TlT|%HwivC4lcg6%tH{s#iU<hWliL2#I(l!!C*Fo!n%5zKg0;k-G~0A?Vv9!vBbEt6NI|8yv*LKmORp8euF7geIBMx)P~T4YW^X*-bqbGU0}t@;t8h^Dr*0lr!(hU!?9Ft3xK&VHd3~}WAC8p*o9l@Cm|PKjkPDA>3Ija-O!>z)TqA&HEV+;6#Z_)yE2f6?mmjs!>i~i3Q(hN$TCSNIBj+HZcBfA06bN&n6kk>CwTP5s)f+0rtxJKuf<NItJlRE5Us+{v1MD<G--Nj%qANE@mcvlc?`BgBH{TZE8$RKp-QpBsoJ#UR(`qb(Nmp(|f1_(tOchoJ(wf;%Pw>5Ft!)XgJpwUX1uksVOAl}Dm)}!*mA*ihKZk^e>}Or3QcACKuFG^Rr&fd$2g@WBU^#UHCLNQs2N^a~csLdiS^i^Uc8ndOV$5?4a28tnbEySI(hHLIVp~O>l57`c=T;1Fyxe%!nWBt2NnsNCXF*pCi7&<tjtNy_ERA#z6)O~3%_E#(03u*aCPwOG1eDq+ph=6UC;B%|0{{dwF>GlOA*6%=1XNl)G|Sh>8Id^TfxZ(GhrS;G7J}HgcqNO?P{+`#23j&p#D7Un1&qTCC%+p9KV}K4W9TvvIbf>x5L8==rvqs+7FO<SDD4NrC#=R(#k*Kp<oO28Q}CBne86cGnm*!N=xK<ofFjntNMJed;vomsK;vaDH{s*mUD-yR6U4%rDRYlfJdANRp9p~x#h*4;(LVqlzKX-Q0#58@WOzxxNs0=J@~Q@#s5W{{<w4yQ5J_>%js0VCvTlGuOZf~Q0k6}D<ITr^;2O&?&*XLsie+1wjK1%o*Oe&?`DsgFQ9gC~&kE0@2bjF^cHvOR?syK?O9A7a_p*&|FMt_C)n1A2T)It~n$O;t!4@qmF@8Q@+8zHCteC2}15dkA>5+7XPR7q5nG@Hzp82^Jw3Y4n{9rxFP?qc*JSmYe;S+V=IJ%BkaZci!PIhb)Na&G0h2rWQ{s0aX4E$Fo@Bp6&7i*uwN3^5Al5iS)CRx-#3wtD9kyf@S1hB}ZJI!|{t%s9A;67&jOC8)3sdx1X+T4W=?cc*Xfy<n;8DG1*w<Gn&vq%B$iK~dZ^T@5?Mj%!5g%K!m6&5ES!4OT9szA})M_ow?Ku@-NGKVDc@ICiJ02k0Mb@MMRy3Y+0EN2-mI#HH65A!iwpA!5}cHi%QN!jA`N>|QCAgXK$T^-7?ASSX_Ac*hL_9!?>Mk3ULw_q2($A<ACQN3Ue>4A=&Mk^I#3MYSw4q$J0aX?}}E*~Z8)wORv{3R}qpZHXM(|*3pns)FZbi}DdZZ@mV42)uZMG48jlDg(}go|?4v|Ai}NK_G8arFvFP!3+ku^I(sUC_Ar+s$?)2stYVWr#m}g_+<^pa$A`yO#7P8@|SB=gpN(&?YYfU))ITEYm$fe!?B$BF5}ldHvpW_5yh~^{sqq5}OOvzk|kdyT0`I=sipngj0!*!MXAfYY9f6s(5}=zQ7WB-1_byBpPg5Bnqg|>(&&hFKk%4g6XMWZLYmYm7iKDR13qDHl*;=^V!%R_;?uO#lsJF*Q0~?@YQrs73VB4%15q!8#HXW2er6-k^Lb?t3q%W5;Dz)Q9SyY$SD(}#>wjqbdoG5j5MkkaKGYxg4O=y^<kiEd6^~~z%!ERpX~R~fqCBuF--9RbEmIAyZ2a;PWFB`XDTC^e;>BiUtI3g1Zfi1A^=f}(M5Q-PxclqwN_D6Soa*gToi<K^#JEN@o9Q)@B9U`EZHpjE+@RrKyxw>2#7EBu@A3<lu>WK4e=La?kf?Gv;Goe)<5O>rHht7=P>EA*?iC$<DWrxq+TSzg6R?vu+27sHBFZsy#8Qnj*|sB{JSw!G9`DO90Z&5u<((0;`4SPw-Ou~l1w1<FE<V6J;a$Hm6y5!3zPa8{^K@P5wLSt$+F`Z8eRZS$EsvWIh_Ae)AU|C*u>T0F0HhX(s&>4z%xE@l-QeRq7Ko8gDVR#)Z#yVS32$Y{udG5A&S^a>o434_2PTwr8RCG<&}-g{&4$h+jq;s1)y+`{nSkwc%_r5`erE4mD4b@S%;bz28(b>V@{dE0?ekE0{8)dM&vBa1Ud*WC?jbi)5+qoeWh;!&ET+;bKdh0ozKP1ZL*!p70ik^hfwxxNK;M@_TdNJHAi%B+V|(8A6|3=2V(g#xV-ohjI8donvhlN$ie>ZX_Dmy6VEt=&eCp|i7p<C_LBp{L|-!BiV`!d;lXls@@w5I$_lvykrh|B*29^c_te4TBtHf@RsjlS!$crkS44sXl_vqFN@|MKgy=+Bv0<{~s^%23b?9)8MF+JAb?n0RThw0u@ItiXex|}r5~&?jI4*unyqa3QgL_hX3H;MkI9dg=RQh>g!fB!&7c~WBj_-mGi~Lztoqz*sWj5$UpBKJz1`&}thJq}g&0oAj@Yqd7wd^J$kKv_u-b2V9TOL6LJ<a*fV*cT5FRdP>YWi;>c@?>{Byv@b58!z4cLfbdusZcz5f0BnQ|x@tmdmK?em>tjItVs?d;=~+Z`Y#Cl+UNGUWiQe?A-yDz=k+#=55#wj)NX)YUZzDRGvUe-B2{nM!l#F>d|VDN(Vuk+P5iErOIHI?@nD@v?<?Ozn<B~f#d1(=~+B7Gs-{m_8<s8XShYgm?NJ6&L1nvE)6WNEEJPjAjM(3foNiedEfAXzI<!^B{DV=J8fS9D_}HC^c)vNPvqix&pe4eN!AVI0xh&M;6Le0H<S+pNy7Dp#0z*S$c6FI;sgQ>1@Qx<<+-toiZhXe4W|R_zsNL!HN)vd7=I~u6$oyeM%hThTjDBK*6NtQ*#87GamC<I!nt0K3F0l0?;8$<AX#F1fdiZX$5I59vk|bRQn<csIfKTB=nh{qDH#z<F$0s`Kw`ymK$-<FhLi(3F_(u)9SnvB7840d^Gi70IJ{1(oTLOIjik|JBlvBAqRF{~$n;Pg-sEtAv1An_d^nUwwF$XkFvLHk=ha_a6O2w=%_R2WVuk_?=2j%mXC66NeylP5GR8OC$89Y`o&5<$VW`wsT{()gKu@0GD8f3AU5ZO^62tv;{>jX3dNP%fGg!pz>Uk~&$v-xpTb~7S-LM;llcWIP04)kOs$J~8o6nEJU>}rGGyf1=p3}lVBw|fzaDi~@dwecpr|mDJ6cpL~W<QF-h+m3sP-O_e#5iYWoe%<vn`@}Lrf&C<y?pm=(Cp@Z{FZb`Jp8A_uQ4ZlpUJiqo3WEn`gJ9ywlEw%f;25VyGLRr3}&BEwy8cnJ!%n!igmQU^wVltq)A?14O$}cahkiR8;o1B_KH?Bkxm{h3<<`XJqj|<Wz!&NbPvuFKkVj)gMKpz)UxTOS~?Yp$rf<<=BYQU#xRW^SHC^r%gwna*2Jc|O*-k9P_`~{PC<0!z`ro=HWv~-Qn2v#HuX@dAD+I`uY}z$s3wU`!%c(DrZ&~0qQ9G4*(}i0ZtQ|hy|;?!nZf4kTD;_1n_Bh3BGs_PNdvUGdY;DlIJVW;&pRiuK)(AFlc-2rU$8G*v!Z_A=fSu<k(v3S=2i7oiDqazXtAL93BG4G(hl_7ziHje%czw2^hx>Hf{ZDRo0K)2a0D!oyLY?eMEX|5=J%;{I$wkdg9ik+u^#6WTd2<@&X(@$J;b5_9M!+}_8_QUXS&-@;<?=7o1glicknrFa&RmUqv(;UsOr*N+vm5UvX6XCDIpKD%J1~^{8wb|UERlLbT-q;BoiT)Zuhg6i?ImTbaS7B+q_%(-)VFPzaGQxZDPnKcGK0_LrsoEcl%2&-8>p-EeV=I|D1RCP;wHBtE<fC*dN(`_$;pC7vI+&q2n-AX!galUXyX=B2<Sz-vus=xEhPqMs+Bt4i7~S8=MgF@SmXG<#36&&ma2`?_=P;OWusqcK(}?G3Qfnm3U8<2jk%_W1DE>U4%$whQ2+Kb|kJdEPC)|g7FU(B6@Z5ZtqveR$Ol<?@nImj{^S9wC=rYtXyeh5+^;uwyWiY#{}p3u0Qj;9TJ-HBCeI7ovi30TX#4O;czP5dxu^;c!gsPWw}(Si8XmdG>;N&l;<xF{0e#a61p|1BM*a=U7z3A*$cDzD73|^RJHvTD6}no;e8-h^nLIH+vN}(vO&-<5N}*Te+L5J*6A<v;^}K5k=+eS;6<FYd(9OoerQDrmt6e`db?&%2k3iph${lKM+DJWc<)i+;21N>-IMRVh~R$)S)L=uKowA$M&Lu<n67&2<n3z?k%z%-J_dS~s*>CY&XzYHjy8m}7_8z<NR5#2`3R}!jAV-LxUT$S2EJ|bY|Je6=-km;kcj+~gDdahjNNoUd~E7jSaa#DkB4=i6kUI>tM?C(N{cj+UR~Ex0ctU@6HF}X7TW!GqZ`SRsw>YA3<;S^2PxI5XRMmV9qHeQGMog_vpdCY)c-+l&ML15Vw>3Md|uuBP3mw1gAw1h?of2UFYnXru7qez6OMy<677yZY_kAja`+n-2U}#ogBZdKK5^2n7X;t+he1a^n5I&@(NqNHuq1ZmZTAEps(23LwpEi(-aCo3t3&2t=uh?gm7em`w%i!OMJhi-RlX&UKrm;3MKqQt^sid=f^_A++#P?tPo%Ly{m<RLKZsOeegHn-<VLFxDzdhYB6oE>8iv#9NHTz;N_iHb5s0&6hM8cAbjtCW^pSJ$Q74dh{({y>elZT(@FFUttsyk`+mMd{C&7Lg#;Sguw9g7<T=RYN{R7UVCn5Buv^}cc!P5L%1hA29qgH?ICd^!<f_@XF2XyWBir}b#{!y%uX=)#wLBG433}fOi(V`*PMF2sTP|Xq@)Uj%X_p_5WR-{*$z^oBAyFm`>CeFguQP^^upTRY3ns1Eni68kaZNnW226}$wsy&dy5=fO2K~H43$(cEj8A;(l%4+dGld%+EwRj&3pTEk%JJkl*Y9`iP8$X?QqJ!Vi+YZGh=_|D=&~(y^3f$NA0`-rL1>P6wUSmgfHYC4OJJKv)Fte49asX=)drR(rtDk}i(*!2bK!=`C2k5&T@58bKX^U+Hsc@iHvQ#8U5H?v)+3%DO@JTQn%zw<Po%NQkJv!Qx=o-uS=R*ezlvblFAraK?=Pt>4kpvBv(!-(Z!=mj1ntFoFwSCW~2vJcu-AmB+sg8W7^Um2R4kTG1WfUP#9dN<~hIMj!%5*x!_}n!w2&^G^+|PeMPPrG_k8`>5&sxj6vTne$5Fe#mAnMK8%H`e-uII+DD@#m!2^6+3kdzCA)CDpG5iSymlf}N2d<9ZF!3R75z9N^&;>{dYfGy`3EDIwL<tK}`L7v%L$`cw1?S8=vYkt_t#)N1i?8(TPs`4ms2%X(<Yx%yt4^-0Q8ufJ^W8_3CK8ZwQ9f!|5bt+;lI6INudcNZTc2wV@nTA)lFN^*hbrkb?7Rm>os$$0}!x75EkIByxLqkx?h5=fU{}3k#NQuZD^<_=oxs`JWNz*rw;-;k24MCK!UVWXv&ri44#j$NtwCi@4-vumNhA?F1x))0x34(Y^eZ`ZsaXIO9e6Cd?_Kjhb8jwaSGi0c+vRj|-{laTJkT2`}Gx;hv-@b~_2)_<`TGU-@tPbT(qQ!?eN#GkP6{pd*`QhMf_gAt;Anv#pQUE5kJo(_bVWp+-!|`qqJn0KqlMs0UhT}%3ja)!Y<EsJ18Lq9akjsDY;e!;ND&aa#K77<96@|YJC?7u7G9^=yG@pFz?C!troS%P8EEk1*&L1^qF2sHUSZ}GMjxs`2_VRx`jKdY3nhWnU9s@A<IpZ?{zDzR6C!c+aJUAl*?8qv0bg`;We-o+<f;`xWWL|$hO>#&tDBc>8By4w`#%PzglkQgEHG#n1JI2U`ZRlQKzBpVnWeGkFtODeESW=|S8DNWX0KgkeKM7SCuCE!6EAT~tmU=Vtx^S2goB!!cgF^-eT|U&88o2<bKey_fXTU-vtPT>2j{0n3N<PQS`^t%}5?YJy&GH9PN{Clyq`ikS{H6s{r>6o$pakee9y}#8^#tT;N)ll2qX-hE9;E^71KmY6xXN|suM8rwK+`!Nx2q2T$xfh_g`DYtFz8TaI9F5RtYiKA!SG8F!<a{635Mm3u|5+mY=GVWMb3(Vp4%w=N(%s2*Cg@((K!#QLp=HSN<C6G#`=<6mI6GA?gK1TVxa4K{$$sv$}h-U1Lz`yBolAv$=6748L6DF*R@54^KK}n*^}(%FJadAE;7l#L#wfJ*npQTy?QQ-C*@n`H3X)YiwmdKDGyTLck?fOa(6A}+HYHnGk!?vZq`j+XRC|St*%y&dYuk%HWy87#=o`+=hz2?)!Vd#p-f3-Cg+Pa$Ez(XZ9dc4qHeeP_J)jv7sD7LwWXXHsS)9_ov#W4DwZB5Cw^BzZJQQK=f2jmpG`MkzR$8?#<a~{@Y*3w+C1!AFw&0zPvOVA!OR2(*>A4Bd(3`ZJO(9&zyYcHuT@6(3;oY@5p54(Eqo}@>?oDE+O&JTHFCZMrut2kKds(;&xj~*Hn|}Hbj#NLL+wVt%@Ows!cZb~r0g`8Pk2RlkHI(G;()*nEg_b=6`s`tIT%~ag&3^aa?=N=L~64@%w?NO<+)zfYwH%&j0Jw#YKJu}ZmqaQQqro)=Bxh+C#8nlPZ{?3PYH|>>H(t!MwIA5sR+U5_s`Y>$$rxi|Fa{2qP`xTScwKr`kQtOq-eq-e+wDU=1sGL0K1Z8;lQ&zwZ1T;)FyW&wHJn#g?ZDCR4y^^5z<ip*rr+}zkr9f`Hosc_1r0PLGKC_Y_Pe}FYCw4$Mxo2gQuOAn|J-?u_{+vz`MXVi)?R_&zg2$cZ4!*^7#f5nBMgFS4~aWM~*#vvzvOJ1G*U4B(K{&cxcuzD1wxB%crZ$pczS89rTi!zdBm1i1qni$PCCT;(2=AE?<ie3;+e!^HkAr6ZM83@@q4;0H&W!+@*qvx0ew^EQiW(ou<o|?c~_V+Eha60{SN0vSlm)wENHS=cJ;tvU<3+N1n<LYp)OYVwM0umyeZ-o|V3XltuwL#<cPv`CF^!cJcwp6t3KQ^-dgsM4i+Lw_r;fl~<UG>?q7`U(n|Cq<V1z7=Jsxb=-~G=k`+k0@oQi%)@Ax@US|VvOyN1Q}3R7P_j$4W?I9EtfBZ|%2{W8!vmADXD2T%w9+>KI&Ur>z#^OYiAHjq)b-p1IS1`DUEizxLS^3i{CsugHTR>)hc^ib5;^PX98|Y!pan7n`mGC*lD=#H`t|j5XP$$R{T_**<JJ$=9MVFZ0$B6PhEH$Ooo?DJqQ%~N>0P2mIgy=~r$(AWV=-z+@rNObqr%1S+Z592Lytl8nsSUK3tCA_X;@!txb1-tMO~?cu&d?Yt7ULC>SPU<ZBXEeV?lV8?0ZYxYeNj=#NnB|Y1#MmGC3YDT@0HSSi4F~h%E`0W-ch-W|u^bhHS<r#`hKMP(;ipg?~>h&RZ1Oa#ClBh_<<vNIykxexH-3e}1Whk*uoNd5+gf<)A<I==*L<hQR+<(l6rod$|rq+28ARI~h-npKrDqm<({tegrU_(+53RzAbSV7BydMUxTs?>h`{n2mG6?P<RxS)6Nd5-M!37Sj3S#Q?#ng$%F#w4YsSBN^MZWKmx&o`a%%?vQl6`&!W<Vy{uV%7lmRE8Z~0rJ@tKA+$RDQIUo66IHHwP2Nb2yk^obFa4^Xm4u1SaR!;5*0*1#MkAY(Al@wxXFCN=qRRA<>?2sYt{4)YNx}|mJwBe1_QBls+a@{@^O?+SLU6^S@(x>w00+Sws30~<GnN)RRwFBR3c&prq@^zQ%PbpcC6bThC$s)Ly_Bi0)&e6j%lC_5ZF_YJ;C|jXqCI@NQRI6#ZzEzIT6tr{h(mKX<-u15pPnbD|XD$Q%;w=f1?P5xV8V>vvi53mO=d$N-vzd)6Xb{cCnz3c>I%!UwyEfT2+rH!AB^e4g%6HhJf#xhT)skDn&3iBBOX26a^|z)>_{gv9HPtoY*g%4eC++PZoELaux>5g=btUB{a)I>*$rZZ_W<-Ap)NsI6{O@})@Ist9^1s8;3qC{7p!_V6_YvpADMG5vSjG?4;LJ{i$ma}MKA4W4l$U8-q!Xa~o+;9YW%IiX^;qt@uGmY1+YbXtB2Rcq(%6kKV`$y>{lksI3z;kv86?yMr&fC)_C1FlI7&T7d~)LA?QJ;v%tlXA6@M{d#oCnV`s;O!52AIGC_ns&I~ut72t{0^A;zuj*|(G2EY3#t{p=-fslhCY^!vt+B25CgilBTWcf$cmK}8T;$cskBO_pDkLGzjoqef7~NMx4js2WKbd4MgW2`tlBk>Z~FM-TVnG+nv<`_;pCy3Rl+DC$WI2>~2Wy9XiZLt|s=Z#nic8|SOP<+$Nwn)ptS&4uo}=tpy?=7JHTaR0Gl-hHqQGW7?7F*qzWg_X*OkVzYQxqSEtnG?HwS4_tgS)m>-oO)RK(_ckF?Czg<Sf|8)iDjx#L2`0rP4&`0o;_S^D3><g$_J6P;<(Ps7=7dryNjn$ELb(-+vLnsIe1;BS(F-%xmo64GlwRMNDf|7{P80wZ@f-Em?*ypjzB+3brp%V%POw3+lsPV-QdrE3vldk(2def=n;^EA(?TiF3QOJEyr>mQoh>|YO?!}qW@PZ36a-Zy6n)a!&jzH)B;WNAQ2F<L?i+T*a-*DBv%>>scB{Gxe^~I?XdK%+tCm*M47t^9+i}+C1XDK16_&c0gUBn;;s*3Wya7TcmG|l<yn~aXYnd*ji3xQh!3xW!gSd8JvZFHhGmM)kyA#^e2RIM(q`iwr!yX>gYj%yS3Cu}e3;4+5hlCakCWI^{b_Bmsl$3PAMS6g)Pb#a=6KN{y6*lqrl{VR%Zc&78pNmU5W~$C(}ZPiYfp@&$OJTP3%p?=;cVKAwIB?98{ht&l!7vtxED7X1n~vePeoWf-RA1v1>OyRsittOMscAQ2-ym~Evu?&QKxU?ymJIBRb#$1f@~s+Z|WN_fRRfBBSw48<+lvsq`J`^k2cjC?S^qvxh4B1OJ?&tZF_?Q%I4=6k1#Sk2e-lIDMM3B`JJ1l*mGKy6sh3!H7=TaG{!p-PBuyk<c0c8{BVj)Io7eKd_1c47j=3lAGMUo4N&I){%?=aOl^EVV4nuExec8;3RiDF^M|fv7xp|KY}eNrZBV%MQk~M6(4?Ly^hU+DWwne?uG1!2D3+n}O`AU-vgh>K8|{k{PuwJ2jHl@<LQlZ=`8_#W$mn$@xy1j(-=r&B><=94^cuh4DN>SELd#)zH~Gc;DWUHlXBTB067PcOH`?K0D6m=XU&vY@Y%)yO?_omPxGW~5*;b`5y;&ED;@Gz3-<@{@Il6OTKisxlhJq|WCzH)a{3YRyq~t+1(3*gA4^J7%q&+cbfh7g(2Ho5U`Y%ZdE18z)4ZN|1)Z(D^5~U-lvkLQ6AUL65#SF7%3DgH{drE4?ghv?@78{spW-~g2Px2SQq5eX!QXs1#0=|*Jm!u`Jqmi8pfgY?3*-$V`v7jyoK(I*KC9e+vD$7+r2VzRNktpF*TyjAF@q~{gGYO`XpPDIP(<8094;T9wp*{!#p~}%;DDA+<mbz&?LBLB{iE|xLSp+7!=cTd<kOBqON<J08i3<#n4$fX>MZ-RXu=Lb_@lJ_a5CUyhKmKM)oPwqmdRa7nInkljql9VE^bk-(?o%Z4GcgBB(uHgV9JH{8^GcB78VaM#DG(u0_dff@j6Uw8-q)WYvppQ-FbfE@3k(;R=u!xMOhn=iaJE2h$gM!oH-ll3ghi11RR+R|AK=C~sLe#FgKID6y)VVPGpdGp0ofs28epf~FJLOwbI9n1S$`m!olN&F@{<ytA)v70;30K=i9uF%eV6nK6c2C>Pe^VYcWuUb;B86IF+J~;79oy&GQcWmP%~IbNsZ%XU^=on2Ro&Pd}}H*DF(ifGIf>ED3Fh$ThyLCo7o=57klriS+L2AVM9)UO>{42k}ymYrNgKl3TU0T>#GV!2VE4EAJ@q?o#rupKAEB~P9DEYIaJBJ&3Pr8j@{~u_nOt6&Rmy~&OC|7xoxFm;5}z(k~!#Gk9Y_viha2$%fA&C5X~DPXaDpf(Z7s*2L3xU!8xa?@yz91XNv9hfmEBmFNLlHoiA~}sn@u_bJ4DExxak8{kvG#;g2%+eTdTHMHVwJX}OGxi79L5)7IZ|Bh<a~UvLfGuM1p_a7%g}GvgI(zJ+%>7ZYopk_Ee?rn2p5AR9&XIRC|XJs9}r@p#+^Nm$QElfP4fI(Y9?x(N2<B8r#4iEm2b$?|FET>Oo>9S%=#kiudLdlP(eEJ@sN`Zw<WJ<~TFS@5kKG}W+>-D&fw#O|+~d-|uXoqpd<p!RB~R*{Xjn*ha%b8`Lm)=C9at-GabNN*R}wq91sq3s!cTt4Yk0_kPtIYch13|8?4doh2y4_cpL*Ppy!MZq6@NH#<r3ZR3dI_6X34n=vk$m0`&r?lvnz6+bsXL<6)w;^A*>_uDkL$iBr9gW7rVbkKH4(fNSn6<sSnz;<n@XDUP-JlikEz{So5;cf>>cLv<y-Go5N_ebzb1-C2qsR{3;;@GgY~uQKlFPgCQXd>}GVSlkW#uzBHw*%<JB_a|?}D>^<ahE=vjrDLd@SBMIX%@ddeXF<F9}%)l>6>t&#jbGTRuItPmju*lA{8OeG$JT9a9J+<R)OT(Gs;06A=fXYQxN~6t$wHfZg87-aAOctX_tPu+VsfrlzX~t8LFV*>J8V7GPX5MhG~Ms`8h`?+i5gR~!-zR4yBCAl9S)OlCTeX4{K14Oyq6&i`f@IZ~d>XT7>G)yu|NJyn3rwFGUyJ<Fp=t~yE(=6vJbtXAJPg2$mB<RAW{^XAV(XHFBQ?>6m%xSCLYreuaxxhPlHVowXiCPNh^OrU3(gmL)yWg_h9oLhb?NZ@3YN}%NAW1PJ+7k6aF!aOB9A8bxNk%VV3VC)-I0$@6~u|4*M0uu98qbPw3w5O_Sb$|KWEJ5j4*SI1&ZLV1#1mzWuOZ8Gha!#Q!?^-9G*DfotK;tahKkB457F|)4f+=>)CaruprsBEpsP*D!&L!XqPZ9^erH*k-yd1al4J?*8gVtM0?|r9yMvMItfz$UO6jr=t?BBe(uwFlla8yBT$AcO+c+gB!<!?kg)BwcFjRULa(H)gg9DdTKLTIR*E%SE$-%*cgIhxk>f32UT!beE|Li&s{hHrG9gcSxXP~B>Q&gRC^2aC?I9Jj7LIZSK$p{tFZtW<OXEX7!fKuW04DY*)h%=B`(>Asb8HLI590GOF=(nR@XW=F42{khV!%7Id~N~NfX2*%*dk<NWX<)`*6eJ-Gpaw#+YT}~{-+0);m@aj?OFDAJXU<anZwkv%kMH<sSvd)chSZAW&fdm0pIW!@nyv9-|Nehges5tNrVCP~bgX8Zji3zeo?C7De<w%uGL{^VU!tcU!1Bn<oK+rMJFJoC}kO3(#i*PS~^RWo70a$>es>VYRtg`#dzQmG{y<ADc5POg$T*%unx3NZHjztd#v?-JlkZ(vR4|9A312)M`%s&ZQDy@v7I3F>Bu;ItJmhhdBQO|F~6*L4=2HFHooe6|!oQ`vmcaJfe2nzDGoGx?p&0s!K4j6wi<1zF(S@e_@rj@&b5*#9WjtGkS!R|8^8f>Xdwp=J06fbBtA&r^7=n2iPTr(te$bA+a2%elw)IaJ#M#=51sjnC-p{qDhlq+f(lvj^WkviN|#?teig<h-P5EkWO>(c#t<HNAjOy0Vfmb7KwRHiA$GQ}q`-D-yebR%OWeMYPI>oSo=dI^>l8y7$%X>Hxg%LY!A$+nCZETu4;Nwae3Iu6in9T;&$$?{&^?aX1qxrZe+R6*qgC%+{N;#{?0rF{k_vw6IUA{m;h_xBg;ouw(%%!sHRLjJk{@av0$f_fxR*GjUv!H=)ce#Z&4vRPs;x)$i~-e#d^SC>D1f3&4tD6WD|)D7nC`ujIRAIr|0O#Ab52a-+v76imKfAt${_|d8=w7izGK-alqqCblQ4CK06GscKe!Om4F+htwI`URLbRc`<KGUCu9CuVXM(}!SB#OW;WKyI>o@>Vdx`=d%YFOJ+|Yp2bSV`3&X=%IMcAWRlQMO=y;%>-Koi_;Yass<%2F+F+kq(zl0QGcqnK&L=*xOFD$i7kc`I@6t{X8<@}bcbVQmUA8_&xE@YUFgVvGjffPvKh(WW$`izI*{o}?x?ggSY=B5E~F=OoCB%>Gdq9bFJxXwyn-Kr)`lPAKkhtZ4T2+vHD_dQF4SE3%lzl;4-g2F*{U4$#Es3_AI^NTNyS}(CvYUu1k{4jAw)$BFM)(&NhzgIAil*j!}`T(8HouLfmjAPPcK0=BEN_oJ>sZ5l^U4VBrJH4b98{zxTZsM3^A;$v1ql(N@dksiu{Z%jUXI?I*bGWkwdXhLpG$<7k>i&Q+{qB^a5N{kc_biE=M}9!B)?yF;jR5CVt#P9KlJ?Wv!L^2eF!h3{x2NGv#5xg;L75KqC1>j%HR*@##;be^IfXmE?&}(G`HY7LEdZ14Sl*5N2jyKPvCZNbXf^5+Yn++ev0+t(_?s7@3SIq)8~!GG2J`h4v*VRR&7|2bFkG$PJ^El}s3Lm>Y!z$6Lyp2FKb^)U<dKaOmPm$jEVpmIYtS&`~DN?{X9<aTbXw#+dvG;|WVV*}f#+0->BK!yP{ZU&-qpQee%8brex!s<n-?G%@OsVq}(-xXt1G%|Q^NMZn+503dEv;hmU@x0t^}Z5L3~agZh(AB@-xX8=es<@$)Jcfem#Z8L5C6?X<R6v#+CHzf9IwS;kjZkdj_hg_lykeTA!#}|M`8+-KBP7VAyY}a@_6dquB6jCk8)NRC$aR^Dp06%6WHomStL?*u`ACDm?4~`QCskRT;QAiF(a76S^qQV|=;D&1gSq27NPlRtgExCf_0EIX0*{C}pE&)Xpuueh+QoF(nhFc4l10-`0(c!`6t0yyMH}?d#k~fN6;=G5i3tiutc>D-EXw~5_VF2bl!<Ze5kZr}@%Csppi{wb+u*8l^yon5Fkk-g&<9UOrU@*eW8A}NOBrbkz*tYD08D)glpp|F-;M`&ujVk!MrizGH=)q(>Q=dZ(6m!yvr{87yYvBV&$g&x94CGi;sdhiRNtyxVqLfZ~U7A5uMpj?83*Pw%qN{$WjM|<}9#Y3-Sn;I#YxByEX+ZyuuXQWu!}raaXYM?iT0N$>{)$2amyo_qWMOj5s0Jo3dyEIBZ>ns>mFAGuXGI0ZUse_U9h)~Rx9EUPJjFXXJk0F)U)tQu{5QAJXC0huXn?dOv^m4`SEMBTUE0-N`mb{Jdrr}iw@fs>ng8bcTNVB*GZ3rKf5%S!vDv8Km0M8eVRzua{`bVjqc{YSE;kuUXs1XivacW4X6vMov3_wZS$60l3neFNdiON0#k(k8?Ws^MetjZ$s1=pxx5=9j{LpgYxXnU9){AWA5g=A%-37uvp>)JziHLVT8_3cmp#eyZ`Wg%v>>><7@piIC;rD~pd<s(|_mvOW(3#1ieI(x>GGMGv30-40it3x7ApUIu*y$&1H0F>PQ~Uk;wihb}T{b77niCK%h1_&pgSuhErPvlVP;<rlCM634s?;+9ar)XY$!Nj}%vRN>zbbZ3ELFL%@$LfUhBXp9m;uUc!VG2qMl^VYhYlTcW>hA2f@uZcK?Tz^DR?vO?a*E>#X`p%L*Rt1tdIo^<@kUZ$Ku)-ld@D>rXq(Ux`+~<9vpf)?o9?1=nf9Tzu=LP&uD!WCe%n-Jt~;(8d0Mg6R@pA^<7|qT*+(%VwMg7j?A^>*q^YhvXsDM)+Z=CbZjjtWduGUp<UL%$Q}aiBVXzI4#!^Y;OQIer7CD;_k){ySyycNQ2YUC6-qh!xc)b8&1HDg%Ffq+|2IgN;l}&k2uP3QC*zp8zG`C-rG>ndRSZFIU=XsQe-CtsPOQ61!WueX8$^7O-E2qElz{I0m0OWLq2FJol0gGQ9o1F5+~JEvj4?^AueMy55(jmt$nsT{zqaqcxueyhYY{)caAR5p85sU+GN+*#0<=Vmo<f6H$pM&;nNw-Bph$E@M0ZnTf@Wq?9$36Ca}d<TAzd%5%2>l7^71<L@;b{+)uYd9g%Pn=W+?s0M9w|?yt~#+@nTx`yo`F$?5j<ld%5gQymS^OCiimbMS1Dvwe0!tq_nJz2}^u$0HjTH>VJ#5qi-I8eoxQKp|j_O&!=PEf8U+Kx!6nIB*;!i&UTPufGA)&{9$=bW$#U;Sjlp|6g{v`T}&9__9C-{(CX!jYEi2;*tMA%5`>@FDCBJOg^r7HYH$*ODP>khjpf>2OUT_PpPp2CeF25UaM_HeL|ewK$_AbUSw#``fSm5O9jnzaM%@K4Fe1T^*Vi$%XVWa|YrGW#Hk*o<L|mgmx*JWbkOsNhgoDYNAGI!@>mX^L)!0+zp+o2*C2sHv`|{2aE+7HovK@L5wCT?c=`m)uR-%Us^H3}QnS`9&v>5B}yGiffgK+F*A92$cqOGa??*K}{MmzCK`JNfg3X9oT3`vx=OC14~NfN{(vsF-k8eN)I@iBPxG%qpkx=J{q21gqQX0Mx<v2NC)fZ{cl-!~dvXcH`6db(%!<Iy6A8@97}dkSArgser`uM3yb)kKkO7T<&x5)*I`zb%18;`7;^#X>OY<H7HnaQ!5UhAFZ!&8oT>YHZH|)0n2(%b%h90N0(I?dw+?&6_O@18!hWdx#*5><0~FF@X)^Gm;6~YHL;i(FH?5KtB#765(<H6$A?u1GMY#KnKvQ0g^IM-7Tw4@WFax?nJz~>hxI^B|S7+L8HQ-z*VcA;yws=$L>u-1_C3rbkE!+1d;m@=cw(Lhlq+tkMQq=eMG%_n3`?y!A&Zoo<y&<5k;7ZAPqO+qY(Y?-V2F16Dr{m-VY#otmI0*d;Dl+VdqLcI$3O=*t_RLi~V$}Akky8iAQp5p!AVR$(jL0Aw?^&W^$G8vj}e%qK0}j+Ow^^iGf5lm;uRtU?2(U@`%q#JPxgQ$Dyb%Xw~C&Xp8k6V0mnmOF5(KuCCD(4oA8kfn7EeWNIQG6n*r)4u$G~2Y2RR#$jfnar<Z#E#`Tp?3+itHrNo-#pZOzIT{;NaRWW7$HkjRX^k^#B5_fc!Q=P!)q?<GOF!p#XQJYORF8arM&M*5$UF@j0yf#8N}hQFA82<l{Wnk+$I}C|iV1oCyOYQVFd@(X<3#CbwI#b9B*n{H&;srNr@$}y()rHG&k~H7$~-RD7LQ6FN%3gBlic;I`JX3$ZgVVTBKDZ~I}ll(1^p@UfqB2yVTBf*@7fh199iP9Tn4`lFv9un`z->OLh?HET{!GW_4<B)xq9x1(trIUBU<4&7xaVk*Bg!5mN#G9U&cjoI|OGWzE5BnRQ+`zn%RS2C4K^^fe*sL7<QQyGiOjqzTk3I{tHZXSYFFl^SuMuR3LMSRL{QHWvGKKb^hiJEFhiT59jlScxb4_VZH~)-CTToGEFEN!YEneIpkLpaaGRr&)v6)cn8OzR6;XV{)!t07gVlm^YeF5ujwUX<%6lxU)B3VFEgVG^$WS^Qln#AneTtxja`VBc5vLHV;TxQsj7Bn0RA)H-a-2{_0Z&aHGd=G2&bKLb{xN&zkC1TY`0DOP>A_={_e=^1${ADLS9g-!}i40Gk*t<$6I`i*ntw7M|zQnQOPM(ii{ciU<uNK(*T0<pj<dBa57mETj=FvI^x|&A_4cBx^|1LLNNgx;T6zTG#bULuM^*^`CmJZ5EA2?|3xDC2XLSsWM4JDEV^_5{W<&bo9Lm5Ce7cA6u9-hKsxEa_lIrv4|8XH30g6J;(cTb7h=epAN|KK2Hik`Dp+DpB0U-3oLU~%C18Y<f_e#nmzpwm&q?48QiBbli;^QYS8IM1K7?=ar+O~*(}geOD=z|~IH-#qI9d`%8R6;q@xj~O*x(U`VPtt`pGb60c-r~#$zkWs(fm_G!V%BK4yH>xpH^>Hu{{i3vHL5MBQPww_WH|tP$m*5R{8zGm&hh5U0fuNWTO5m)|@p%DPm@us?UDu*}yf4UX9Z=N(9vC&gE5I_M*^vcL4eFyFIZIv7yaIsZr+~#;Zf;|C?KK4xPtF!I?;|Ym$PZ$r3rM;sK-jGsuTGUk`qhQxO_rkvYKDl6a4B)bw4o6+ai?o-ore-XauChcIs5hiqDdeIx?!Yc+A#O#BQ~>;^ZeZV4_>)70UARoj#Ex!;A}^a;Fa$8CBCP-^t@$s&nmgHEF)W{}{KB0Q{5efbO>$eTl~9_a1$FyGfY2jkv=UG~*{E{aj+N}yT#a?ej)Yx;-xXF=MDv#hQQMuT;-HxaRi28#@2LKkWQ^#9HaI#z=<6Sb^Te+Cop*LQruT+C0x$E$XcU7H-5Efa`V-*x8;=|+O!iQ6D^o}<V}+V=A~WSHDIt``=z`E|TWF_6tqW3J#?QURi*_F)#6MO2>6cUzpUM8jvI71t$5gc1WRqz|e%p1%(S2WIH}G)?D$a4>UN?LJ5PCE1m@GN?&x*;%d+pTeSTay9KNTu1I#we!|tiBq{+o<}w~*$zz}L!f_%d+M^7d3Paag8v8dC*ROeR=6&G4hU>73OjFbJ>Yf)k3~7?sJavXTU5^mcy&iE@0qAQag~<B=+?D010DPW2Xlr3q3qeqi!ttGnNWWm1TEtz?0RwfGrDT2{DY`YTj)q9Q`a2Ct144b%hg^Y9`5zi$7;gJOw=8!Xjm3O1{A89@AUhjZRt<UH#UqnwZ699(@n)ltb$Yo?-hrCCi-dOHLH65H<ESV$bi<FU7hkN%)M6XpMACZ7Sp3C(-Xk%{GapSb>N?8g0(q~g?~mzuy^GuL5kM0sI)Uj-6?E;@A+6E@3kv6dvPnu6$SCmZawsd`kL2=+l00?V|IvoC>v)It#(D%!S1sAb$()An*9zY&4GyXII>BPGe~_BN0zcew+Q0(i=(;`d(_#%`5)VIvpEKu#^TxQn((6E^{?;kMp*(Jnab}E&wt)B#sZDc&-TBZ1koAu5Dulo#jm*Qv`wGAf!-LR#gqLQhJ+3>4TLkcw)dP#@tS&JDubO{eJ5IuN^b6<3Zi=7?5YFXo~{+|=Ui;<m?KlIx^?a8?j8&0o@BR1x!$g5eZ=Auxp|`I&eZ|O-qn^}|BjCI4N*$-9G#|%{46mDb6Zqr=3usST!R8rP-hZSBL9*9BkO!!T|>SjdIAnKv(ZGq$7Eozig0Mp{6#on>B``cqR~+Qe!ttM)B-7-sdjM~Ht||uE(HLo++!@yQ7bq*|C%NtlLxDSwx>rQ!j4BjRORNxxlw%UiR_$fX7~986Di4ybH?`>iwgYNq9Oe+;nC);>ZXrYaK~;PV3CM;B|H1;q2wrtbTKj(Y<*v1!_?EAL8d$rFD`wVXk}&QKtS7-Bq#scdx5W`p$(Is)L=DUIT-^Ap;OKeO+5c`*L?kAnN))l2ZV?gLJ>j{M!4h-mVyiw3-XOfy4HIC!7P?NFq-`P=;-kHMJ6CF61rK&^gEJO$!p3Kr=aR%J=4T(M)Bb6J;bqSQgKYB_)Z!KQ<>GD*qZbaxESZ3EP0|tXPLd9AxGVR$t_4sxxR8Nrro_nOggD+UuYC4e}nh^IS9AVK<8(^Y#Yjj%(?6`Bx<Mnr_|*nu?5xkoZQU&goY*4fqbG@bD#*qln^r1qvb22EW)-e)p_~9IOeUshnyuStI*aQ0KU{E<dcC$Oo|K%Raejy_eY(pu`-?G$Lvb}_J99h0)Z-{<W~*vTP>xi*BicU_fs?SIB+6qj737Yy!xxQd%YOMuj#5%uu<Z{pAA4pGJ8}<R%=TowI{W@dH#Kc!zLj|lTx|9<_BLBisy_n&U4q>$>6ei3X&i~@?{9|4`U2a!_BYttZ_)p()E-nY1h><>K2hihdLP=CsCDOk*yN4H2AA}vYd4e|B2Ba!dBf0wo4?l0V8wqK2-h)*t__>`~~_X!#~5twOF|zi`sb51P;+Lw@{u>aOcd3N07Rts#`n+17fvuMW`rUE&&YmOBS8n%IJ2#JR;uJ`FO^(i9>Gj@BiNTu>z6Az%K8uKupTgdLn7A{GGK3s6bysgMo1=&vk(ZdG!P1f9l~XjE!*f(2!n*dy_P!RQqQ4Pq|W-fV)ZeonM5@A>6*sG-pr<Sb3v|Awh^6xZLRUwn0?HLLB@YNGGt8QFi&Tj)er<dBH#<VS=|S^)>Sq3Qvj8Y<`6xw#`Q3RDJ#4)k=x!U|UMf)GJLis4?+t{wCB7-ovQ-DKFUgB%Ef`GJOopQUIFh%d6+>of?|H)bmquD<33VRqZ3(_W76c#fY&(d_IxW3h*gv+H&+z8(=1oF_A89`}_ymQ?KPzZH2j-l@;g$S8tL8BaoLuvx<tRww~iihUPUy1p90WMPhB(T*ngex2$#)-Xr0qisIgt6r>{QSEpO5j-GD{`S;1`aXH?E6Q_EvKzdgDy0<Wj)k=hQUA+fNfwIHb*LP8jDd2Im>`}V4e|uZljF^y*Xu2#69LqkSs%RfVcZ7DOZKR6YuR5Ok_SIw8)i+Lkr2FV2$`^|bs0dCO2r3v)H^@L;-?n#4B4i9@q_w`MRt&NmtG^p6%zV5#&v0epHVrLK%21hXC7`op2<$t*$x}Y7&XA;R&tU=jSypZ+qf1xLk8r^}Sjj}>OFE0+=phNb=(7eL-v$f9NaZ9|96)>|Wr1`eqo^yVnc`b59JyeSs+YhYn4U=qL^aO=zKCTS$iYO)Afz&oG)!EusB|E$z(#>RlQcK58!EfPg6ax@rjat1fRUjm2T?yq?NL=KGl@x`6~eg^{05XG%nR8O>8Im>hgDQoejt$gq5H0d=Ehs0pr~3WZoa|P=!ea;`QDhK3nY@eHRZ0(WE<UFmVv_5R(x|Qw7N;90hkFVBfR(gCjC%vBAec&pAv3J*h^QMC0a@ga(qdO*f@g?y`S>=$D%o%GY%ix==q)y==0D`6{BY^)Uj^u`Kdhsfp+<{dh=r~KLN;|SM&9CxcCXy%x@8WFPae|htVyE<cI-eayHy%|7p}DIA6Z~w!EsdC6szdIanBExAX5{ZfYw45vHi((hJ3R5pBs&7nhQS(n%rJAi@k%xIEe%m-pCofJS(8L|5|k(U$yMU)|KI(^}agU%}Ho(1BAe5}8b$*a-~%k%{4M0B<%Z(iah^Mc;cQB+;O$xv}O}ax&~3zNzn?MIB&Sx~*1XDLHhm+aVSJKux2J(w=*KWUnU0x1}SqJ!!<LeE8ZApYHe6v0_C$miE`Es+NpE_eK2NgFL?X>>Tpe<OxHEq8q>casBjSJuo{%eEVn7!Gc4Nri`-Hwqacmx7L*i1|=unL`tvGDYse#n!!8~h$_DLw#*bLEhK29a=o)jm~V~%^PTLcyN2!r8mg$?A<^!x&O4cCgQNB#7Ipok7UgCaG^4Pr!rO<>duhMQT~z<`+l9xb7V7=gJ;`;?u~6xVcdMvq?Jk-DHyTu~Ouwwd^6kULI<l4q{?gS>%>%L2?sO}uP_6SodE&z>sg^!TpNNc1R~&~f+s}aES>fy6-kO07Mz+_F55^1_cgs||YH{ZbWeld;7u2q8r6*C{*3Ba8E;2ZZrq-kPW;0{R$auUCG{NQ<>iq9>e66)eqwJS-`Rn@TF|xAK_rA1l<%}F=vtM5fGS_9dz8X24sdtS-GNApw=C>KhMV)>~>|XbxwCL;XObxlCX@jn!6R!h|G_96(F=gZoCG0zl$`)uzCuyo~0=r)6ly+;oEh$OW4XD|~%l`&tmcp%ZW6_1B=hVZR^C2grel_w)bmUDKv7x`)!%OIB7ydSl7%Y5Sy4rCU>%Xy=g(F+~S)q*#wcJ6^Bcx8yVaL@?JYJb=1UFRXHRFe%Si;Ye&oaNuLikfXZyeGx5S6yVGV`GHJqB{4h$@r&8ipwx5^C_3!)nIj^o`2_wQh{GVT*WHIUTULjol%4+3H%`Plo6kIGm~0D(;?)(^}$Ja5dFE+t5cYN1`k$XQJc0gNp6ZCoKZc6AkIRd}DTifCZDRx=3~`H45)?P^_K7zQ`Yjl|R8rV0(LkbC<+*gl2)|x`EzArSwP@Fu3pTltUKd7Y*uB)F;|C?|X!%>$=3?dH-M8bRJ>v+{7cm0;tv6oOu8iOFe%1ExXw=oyI!axOz=oq)8xVO}iJ19kWi9HuC1cCnS!5sfIjoBSIfRo9LK+i(+aZUqmzry2B89aN1sY>~-FB1MXkhA5g451TzlM3SIi<j5xCF{7uR{X%aq!N+Fe~Oc$DzDSdd5r&<&6Z8)2|;y9kOxBSTRz}`$08MwR6E;~nmp8pxZKP`B7&tBn+HTi0#7Yw*5SB=O-tYX|E`GQ#hTeeaQOL^?Mw%WR{p$@_@lC19AtdA`8ym3|-I=<aOI8sEnGAEG*QYz9mNsFHAtO9xR!#1}Rz?iAV(EXzsGMB5AqdU?5E40I<Q)he%>Z!&luMlVI^8MpwEc88<1Z<HtOL7{8b?5cExNI48o7El2>k<%(8vT>;iHZR$=z|XM80T6c9+8t-{lEX?e-nf40`5)`!8&6Z77f&dS#KT#AV#to!#Iv%;HY5$p!A@Rfj(nH__p!1NVZBV)#Jkg*mfFt+Ox`~KUCh?amFZjJpS>aHoYZ>Gk<)}!~!j%$vMMuaSPbHp@Lb;FG8(TqU*FrODim0Z}z>mJ7P5PLRAPnnaOSf^Qm92V;oW<p2O{*q<dv-l90Oh47*4zN6<#V;9k)Spo#qoVh2#9;HjoiEaYW>!ZKQJWj*P|$trmw@V^;?<S2A?czRli6@`Nj-~9Ca_EDx|?6`HFJn*Kau6--p?xy=c2@;Y-1YeP^rG;JzN%J2mh}EoO5K@7SIQ{(~=0TedQe0-Izb|+n2(V3Go$e&bUwTaih*sj5SG_t#irBGM+nsDEr%cDg-z4n-)zoP}NnB!r&d5V}bvpcKc;|D>D-Kx*{k+Dw*M05n1pzHT=YT6d<B|Ru&z%*CVi3e&*VVNbhftEr2ezFP@Td~Il)p$3f)~DiT<X99LgP^Ku5~Mie>zF6fK8}suGG>}%11SR15kirDey=4)Cv#!e&;p90Cvj;xMb!F1bgk`A9ww<`x4e%-D+#PYUtf-3k%gZ*<Gh#13HJV4Ltax9+b)^<w7XCDeIEbA;FcyfU+?4P8}$D2SP@&Wgvmcrg3Gh1Mg*2w|k_Rksdafloe@(_d~sUbcCAZhvQH^_@al22;HuuRlkYt1W!JE!aFTp>F`SHB_Qvs*8ey@B#g83A$oYJjzEti{MUWO)+jq}Ndy6>bEeyrj3t`47HDY6L6wuZ_T?lrjRrH9Eos*ZdGf8k@E#RrdO-4^i7MWqBg7;^=mgRe{rcINXr#j}Az|dcWdCHrOq9`70)!^7O)r8-P+&u*Qe36XO&>}4VR!K%4S}%&m%2ii)nO!Z=~Q>Vd%Cbvgv4ngs5a1`ax0Yh$Wd15-BHraBwKIfich;=9P7{wLhDTcvZ=W6eDyp9C2*IX?gn)N1`-2N(`)zRJOobkJD<1C{gW{nXv8g-QUl<~&q^~=dTw8fz-}$$C3umFj*+!`n1nd$U*o=IJJS=RYx|!pODiWz;@hiK)gr_r_^O&WVq6QM`OFo@PfVqUrBb31jCowD#^iFE^Z(&UJQ;@6?wqb2B|)l@(%z>!VV*##+^DB}hrtCp&_Dg+L23}GT||`CK~_Hm4(d}&c67zYa2l~_1PS#|b}RTF<#OLR9|zN=FNG;mgLrM>R<>AqLwhl@yP`p)@KHzMh(<9j^dlFtuQpB|&vEW+vl2u&0m8u3{de2I*gl@M)BTXh;Xr$O0ETb(!~S9D>tOq;W+(2h#?wjXi&4y_Jr8;P9P_brXsrz>fhaOow}eQr8csnWCH)f=GWyC5MaI&o=f0RF$SS}U3ycm!D+lmTaCIbMP|`_re0$0znvsoRL@3{&3~J6QV5%wzeE>2MrI;$E2=IKiR0=k028k%}7WHIEllcS|gBMJy8HBd53eA);%~=6t40%l4AF?aQuMZkoKIUp)wGk!jDPQ9h?Wh3Pu)k0`IXiqQ6s|8Kd<==ny?~++4d5cL{{27h#C08RZ+tn5HK&HPmfk=?T36K&3OGYu4go20Q%5czgocL}jDu5_<b9N;&$hr@Q(=jaJJdI|-vcN*eF(9_(@pGgSl1-IKqjwhth;!!7br3gORcI}403;?M+c_5)Q;3@v<bG46_S+tq6KYVL?0PtgI6tS#*Uuw3}~idE2IGT)72Wup}Y@O9mP)7_4R*-Hjjj8i-~V`VLkR=K-J1}b9tj<SZIJI-nN0>!?`z<9Iu=2?|gR!ngEZE#>ATsp-)IY2T7Sc_S@7Yq3BNgcM@0^)(hYcy2zm}FN;AJYGX%R0OeSkwW7Y;{dz{opy%oGZZAH>(;$6xc!~}WxBMmGIG=aUb|WHAtiHL<VBMdCLGS`Nu9^$4g?xG~q2sN=pcj@}v^1qQib<r1mQ9Nf?;~!hZ=D|i(z9mh?q1S=ArlrKItie7g0iMbJ(UQn>si?=8$q_2TWQcC4j0(Osj3zUOtsVye)k2`&vC66i_>+ax&#sgb2oOEe))8e7SOUzm?K+{rgYWUU#dXrB_3itorO*dT`c_4!4{ne3gJ|ryp7d&Ddk#<C%f99lMz=4WJP6&vW_*%`H3*duqAK_lk867w(@W5OHx^$C;doPp{3S=LtY#fM~qKdjMDEq0+l)6p1>OVYL3RtZfIb2otY00SgNcW*S3R3$KmGyA15@(R0&+Ew$|zG%aI&a4bZCekUab>unJ-_g-oNr&h`S}MIxE31;Apg>YOSdgQI)i?*)Q`mPc5Qo%6GUn4}sKY|K{D#UnFz$?tg}4<)JZKoFu%kYXQRIGClHB-LqnSgQQ|3p90KIiq45fJH;QhG_bF;((L-2y`t|f3zi(IB;t1%vo6kaJv#IVdGG~JS5>_m>}yI`Cv#&W~k3`92Lvlc<L`Y|Bt=CT@V09RD4&bBsCsz4@I62hC8+RQp+Y!pf5Tl)OFq@#3;MtH)%m@TpsN&WL+!o@l+yiLcVA^4^;ddYe%6Z$J3+c)QLx)yiIC89DgIy!5WfFZGrOHVPL56T_iXUCTZXQ-Z4(~_w(oqw>I3g?7G3{@K@+wYi?yop-zwejx$+b$9p>qU_Hi&mfo$7HD>4g8};921sE&m=oG0U`~hPv1}BGsj_c~5oqM}dc@DT07#$~H0K$-h!P{=)ifvd8AV4u{0-oDF`xR!aCm0V`zW~MmqXRnJTQ<~V*lqjRCM{XvZNWs6x@T$>x@%pZT0mTVVmf+q>X1cQQT|^z&QVfA2$zNS{cn;(0)?RBSs+Pg`sgC99EAIqDjwE~aAK78Y}`_y8v9kadjCv$1yXT7IGTsDvK*Isuf85<hJz$sIhF{PFC?K!Q@FUoP_5SKN|*}}|EJi-%{iarG^x-0G#J$lr59$!tJ5>7E4Maj1}k1BQ17}Do6}37<%vIb7z0;5dbX?M5*gdW+@JfLkewt2gY?>CO9u0w=`5*I$mwkm*hA@MOGNr0%#)>5D^))9q6#U3G}Npz{UJ%!YQRxGPe5L<)&o_Xr?a$dxwAJok>JJUp~Fx~hi2Aq5zJG`4zY)cO^}k1aiN2r>l#4?XsPPSZ^vV#(8-ukyR$DF*e#*=!nFt6>$3bEuASHR85sR()O|L5b8)(xo>^xR>W}xfhcJLS#nYYI;-!7)?6#?m58l_-p-c9*YmXD?*I%q|Kl~W`+eCMtfR`S&nYwDe1O7CmKz)5DX&Zw{sa#H*2)XnFzhM%2Al+Lf=DZDUt`l?nZg5ZwG6EeK7XA>uwNr~blIfqS7PVNpA0Y47)nTQ3!klT}6xoe<;-hrB8S*W+LmWK)&HVfq2OhLaoXy|t9)0)>2$~(lkND>BwZs)4AHZy_adZR02-r*+;g>RQ`OTpMMRhRJfO5Sj@;BZbM(%@qT$x1&?X)Yg&SZnQ^0{@vc^e4UkV4~&hp}s7T=>C`zk>Aq$_(r&osEjP+)wXi@ge41wR8z@3<j;(Q&kkae9KE?oaiuJdKWIvQ7U?w!Yyp$PBlL3DgNV9Ql+2y3C`*7ND3<A<Bf2wp~hQ|otaWIXyf6xEsKNiw2Dh!0M6e5aFyPM2l5;Nytks&gq+O9!{gY6w2Uq`+;)}xMpCus{R+uDp5gsGUA*m_Udb(3G$j7I5lvNKt|yKN+mnmCnwoHsftow@o$T+{#~SU)fqe~QkX1*btL4=<WuPiB2iP;yL2bd7p}E=Df&N@RB#9m;b>n%MB<h*Da<>2{!@EH;ORmWyRmCN-T;d6TDem-%G{x)8Dr5R)T?Ukaw6!Oo26L+V_y76t|3iA$p=y*FD1&h{lRr%C7(^)U?lZ6N0zk&sYSNI~b$b3Mly!(G0J(_QvIWf|5Qa76RtMM4{Pj)Znh^*TKm#FaU3`ZF2Q`v?$IFO8e6#vbe2)jva8kD;{0OZWKX)V1ic1?tD`nO7X7NL4h<*F^*jCmeW^jj`UuI4-QB_1ciG^HePtghYtJb#xRUGK>NUIOkI=dvALI%12cZ9Erbk_UG_m!D>{%5G%T(=%=HXX?Mek$>HV)*4mUZ(R;VgOu0OZ&~{6;Z^~56C9_6l|l5cQw;d>cf!_wS9XDK0t%nkxkfnH$U2s{l2R-@>6!L`h=kXMO4(02comHfqsF!Pe#$}0|bT7;}9la@dueIoxP*^hyCytmRf^p{{_^v5N=Z`MbyQO1FvGq=)3-45yM+lOOzR<J2(tAIBjIhjQjFAWSx65VzOcp>HED*Hz2f33IRw&WVDopN9E3Z=h%tQQUumEf!BD6i;dMuS}!dpvZxMH5%E5>S|WZKK%nX7QWKQ;g(cP<{-RwwNRw-6OD$e7XpEqNtS>Dx(>@#h#^d@kmkO2yYfxFVIphZdS*t-=hv9Im4h0mcE72mlPFeB-^Q3B^4Mu*!N;GcONu;0%7Sv6BV~zEsR27v8eL+ZjIvmw?t8I+zcu-$?6F|hC;P0u1GjBs(yam&k%FX9C?~J@7-MX$gGJ0ey?o}<*wN0MgU|gj-jo+UD7Mui%(y!Df3~0DmH!|~CVq@u{mjcKv{t-E@ntHHOixN6g5R6J|LZ+Mwh`PZ%mur{GK+wYA$r*2;d*&s+<TK?&pr5-+8dr8sS8jW~l|KOMyDRIal?TYx^>rQIeKGoGW;X#-rB=|DUJ)*B<Fs>O8-O5S|4L}EJ2ktC7~66Q=72dM@qz7VSi*iqt|L}H=W9gxusV@K9_uyaz<&#I<`Hb=UsEw5A&Uy=0rojj&*M;qqYMVh5!^iR$+0R^2O|td8SMmD7y@79Gn{G5rINMBNJJ}3cS^P$swf<Ep*w+O6V@#3s?1NbfAG`*2w=C0M<nFh5bVI-*6X>yS`eyA$Hhz}B3e&3IJiKF$F;?SHtl<bj4S!hvzvtP{27!p)h^GnALE`AJAPMJu<Ubm7>{I1QM}LMeRNYXxpsQeUT-SMf!f=CJ?PK#KFCSxN&_61^Hkjm`5?wB2ShBWNm*`v10*D?%!||jH#)RQ!YR=4FtkD42~T6M-CFi<D4IdSPpSii&m@TeniX>GSMA^<mo%@}By9jwue-l!M`*mkDB>Ig>W{lqIxsL26s?c^)TL%6n>q^#RVmNHP1|6tC2bQ<vmE@*v}|2&cH>W}|3(gj6e6eopS5Z<F$WS1`k#MW0~&z_Z>B@qrk!H8K=N;#VOwh&ir{$KZ}(v%J;pB6*Xc$^LUVOn@>m>S)8gmL;NpQlR$fzDm&~aXeEeGf^;3HLefe&ib`hQa#Sos68-r&`FrQpR&YO=Ukz@AA@v{9Mmg`0bP0Z26H3bb^j@ko}_rDD#BBi3&^I!pA-K=S_A6Cmz)E3gL$`P`NAH&kj;;w^ZeLC>O=Wzq+Sk2r+<&_Z)={#&?xL?n=^;K|Hk7EqoWY#!kmd`vK)*ED1(RB-S6AK}my94)|6g-RH%(CR$4m{If=9gLnH7lHPuzf;ciEn|B4v-6AE(AA<N!{%CJ;6T9Ul5|=pVXJ#rDR){S{JiWk1OQ$RcZC@IyNv?*BrT{R0}pEX<G&b_blouIz*a246L<fE?e#ZDzw3%x%v+CK^A!g-(!7<D-B@PJb+o$!)2hAR2i0Xk7cq1vtQXg0u|`0Aa!I-E36g8&KqzbwMrCJl1=?q#*vMLyDU+!i8tHDs}>25yiTLRtho>h41U{Ggrlh6i|g0h%8OZlkgDrs5+0{?71a8dqINH;X!3mpt|pL=1NqpqP^Ac=`aG5I@1;Hk1CjI|R3)q#V~$nQ^Jh9PUsl&X{_Dg5?t|ts%YSOOor=M#H=X|fG$P{1aSz{m^P`K!erKP>r6w>Rrwa)vvy(DX`U$lMEHi$>s@3z)pA{zr4eh#n89{pEe&L3n1weQeCQ8p=e$OdW+<r5ezrdgl54V!h06)6E^;$AsUEiaYd3RN|$--vJkM{rs;mNY3Bcv#f=vz?<dI&|@39FuB)7iat_ibLP&L%AvcY%h5<S!&Y(f23rlip+D^@ulGy<k=#ER=hT;M(^Zu?O3rh>*aa!}4W)@lomZ1Ntv148)d&G*OIqkfyrEa?K!0V{|AVq3YI>^0*cfALnFG9{9}33ymLNNJkb`VP_$28`$i2i}UQ8mCXeZV#Hn<hv;{yle?NhCNxFfN3Ru~?ebS>>tX4u4?<2gDC!*DZ-`#J<voiH3<hy=3Q;-}K9ztBe5!hF&*!0II`aT{HdGFZBe{!;fKm0mjg+TJSrZgI3u`Ii+{4J<r*D7>-#=vA9Du~<xd0HoCYpAq6{@>Sx-2Q96$5On$Q&1v$qbd`ri_8bFw3NI*HmqeT#bShn-_is1wLqo(sM9mXY$lSUHxsno$@C;o&1%D_01N3Yb2c`rlgj28r-zBM1al>*+=wH%1XMFJ7%eU1&xQt)lDlqgtVWbc0H0&g>lW|B%}wrxzB=aA0l@p_;lr?7ED!e@HgDe4*43LH|6RE_~B*1IReSKbURzbyRWfR;5yY4tZyZoX|Q5WLV}yA?k5^2PIn`(Am!~QGXPqri8}Q*Nq(SG2LT~gJ^%=aX{Wjb`RUbvdGlCY#3JMyzLf$9QM<x{x$^dDr6k4*ibG1+7?L(e7)f1qC;6@b*fvU}JrAh6Dt1sg6f&2Ya-Di%huN^MW8nMUB`xz}60LEd-n>v6(>aSP3iF7CY?pA_vyzLOBm5r$J{lVDrdM~ToV%@&0kM$l1x*CRD@-~?*3_MYt806m#`eA=nv(6Du5OhVITA3K8rZ))e<3e&U<Jr6qm>;7l!+fl8&1sxA&^pemxRSz%O<Ye%J=q=>E0HWn#ItcX`)kkw~Pb194XeDyi7E6B2iYAm$Zg8{}`>BViQ&j%|d?^^JeEj`@FKxR6*Y780el1P!*EGF)ErauOri!<DZz^T%+VsW=JTA*olFIx9rE~p?HBvaoab-Mz5|z7h34{fxa0{d4x>w@E{hCtdQa<*QQaeQuZWJA6i`qrWJ07iHnG)hkd1OHHuprTR5b^yL4X#(V#)SAyU(GmClKrbn|X1bxyuU7VY>|kf?<VqJdhW;!|mq>e|Bj)MB3&6oi`RaNg*Ycu{KVg`}&#JMuozr67<G0VF3t(SE>G%()K!7$B}96rVyGiex9;bd@nE`XK9LbXl&I=t6Qb-xAV+j7R;jHVi!4Y|4Wuh4MQR+wfm=K(8x1dye3V{CHEvWYSB^k`8z;-&_(f-=q;g?KNUAshhQ-+k4>KCdMf=m!(c-K$+4a{RZoL+&*z~?=dORvluA|kgnD`B|Ex74o`(0G{>P&GTPk!2^)?9)e5C$<IT;_g<EZ<3HI@UWSj42<8|7=F_RACAbAjGReV9*LZa099hAA_O}|NfE}r1t?0l11=Dxi*0(*$Sp2pM~wU|y#az}`~a$Sgu;;~uQ#a571eB0g4h1Lo=kSjG+Grw*xp6^460>_G;h8*NT`H{}4QhEO<A0s}!i4Lf$d1}#5dVti<3zQ3^blJ+s^vu%EdBNf-ZKz4^&)f-jkN$VppJ9@fI$bA;r)kvPG=53m+D&GjNe)xZ)#eP1p;*+F3)110f!H7SQdQ~nX55{xYVppn5(0`Iw^L^+4@T|<8P2g7%HebI93O}oqV~_c(#Sy(RO#aRR_VK-I&#6-qWBB)P^jhcjzMllHgH#*_rPo<_vh)V&&7iJmh2srb^(~VBdBdFk|rb(2hmD~rY^5{>eYlVXE|4`ypv>rHuS4fXsF!Y_F`Wo$rUzyDfOJb6hC$8j=qwr;)sV_@vRa}mHs3Ohma!3kmU}itZ<~{3|t_9Q73xAZ0{<ouvF{fMLKn_FFQ-j7I)vYOcL;bQCc;mmhrIcGEz65xaJpYgb|@!BLDW@V)X*~%Prw_ryvn#z433X_n<3d3c*+yAM)xD)CVJ16rqT%<<n&jC~JkuAFo)W6T-eH-d0`IhU4)*@wX|l;@s(O;eA|fRFZP?I&{Wdt={gw{-Y+jZRLk{RtO@(XMo;=hT1AJSxR9bR#%syQR<i~s|L=?`UI9MzCe{kUhU)r+aO|N>ejK)%I;j@&}DzS*!F&p{n3yOAL`$7Moz?Gp!aoC)?;5HiKjZ^{gepbn^~Xp|D)?&mfO~{Zq0V?r(kRU5p_~d5+Fb_szphZM2i$<lCmxLKmfFvmPDr{+SYDWw<4-j5$6$3w@#<3d0Hpmq+Xz2p}sNa0tm|fbLZw37C;b}b(xnj$0%|pR<pi2YHL)P1nUR3sVNJ!uy$gbUzLGS(au9{i%VQXU2{X|#Y^d8LqAYO1r}9ArMax1&9+jBOJ(M5z6Hi%#Sb<TLauKuX9m{nfifFx(w09~az#=(7G5u<4|%--W&J`;&<`K(gRbt;M3}vDycrEq1;@zK8tR2;<vh7SWTd*IYv@^?V+WMyzNHrq;76Ha-?T?(_N0^u?fH6p;5{Kcq#|N#4I!gc6Z+=o@Nv&+%P0^-2dyqoZm~;y&Oh<yjK_d3BiPR7XDNK1Mz@8I*}iL?ePnisJKaIpevdnnyTggHOXjWpgHpQ0UMkHt4ZArcYe7wQM>1saMkcu_Giv<*l$R5(TEP639YMv9v!8%bNFvQ85=(m~XGXXApZ~q}|Nd|PwH1@9nyXUloC*Hn^Z)$svez>OUHsVk>bP@QVy&6jhz$nO&1hTf)QvEL@PjMucp|(L*ki~fL_KfgQYQu`AeE6@)ALai@V@rrp3BEWf`&4*Gu3#AP%>KUaE7fBp)`!_j;8liJ4qNrOcn^F-q@cE5mvX-zKg8_ZMg(DeDg39ldHee`tr?X4_88sYWp`?2LQE^cD|hLECmO(SfaGXUAZB4_`5H}Yuo)`6fxYPuAtmLdWB}kwtiM?7U1@kHTZ=%3H?BY1J?E`)U+rl%KB2Uh@h2VKl1bE=5H!rk=b~+`<$W1r@GA2ZkrXYN=RZ1bnO*zA}R6JPlFYcun|`M+TN~v--*^;BSQJ=p*M9LV)r;5X-`47t>*An@kZobgz`HY9b2XQj9FcAPbk$CB;BH%N6A@Rsz+>X^eQzwuJu&dl)H;5YDIU<9;wznYd(KuVrc}ikSr>YMJlrDfJ4woN1;h;UtoJRc}*f2^x8A0BC6sXu44ZhoJy)}U2ANqu^cLFCF$drjGVpInpq+m7D_~FbP-xWg16?}j_fAhL9H<4x0xSc)rT-EBh=#!ha%f7>Y;tR@j)#W6p9n9wfx7Y($Agr?R;gWL*IosMB6_yWusZ~OHEr!2r3H69Phl>d2EN>?c<*{##vA6Zfoc3sBS{f0789$HHp2;yBESgKVNg2brU=NO8|zVqm}BN*{{5m;vd3;PJHt|JK&dL&~&Z+n@xZey7X<+8EsVFz4B|2`wH1g+4udrXsH%!{I7VFnI+4lfk7=O-p13b%!eSavfOCYU})OPkRyrf+;(ALwk9V^L`TA+(DX!d<%>p^A=9=`wQ&$@+60ae9)TR!Ek-~nK*X@>$<){q!n`wEn3!D8w#7Imw6CL3vJmx0>5QeGr_}L-+&m}^7$3G<6~oN|vr^IDA8@@}-5E?_9fVeM;YGGsZYw4zR95UF8C(|%@Wh30`e<I2c6l#Pb<9QpsO_$GyDRrxq?X2Z0aK<&;lr$^y8+^ZyK*4hfwjYB@vNDpCfeQac?u=Bi9IGYjZ8%Xf17?6X(6@Nae>=|Oqzk%yyd{pG01#qZw4o%(-U?C|Il;K>#9{)oL{GDjM?gZ#?kYdJw2D6d^q6UZfg!GxQ@b%d25|J`XLIN6&K5s3|zZlMF4EqCp^OEFHXqN_O>H&91*|nDeO`;v^;U0CE<&dc(IVXNs6eWRSH?VEx#amMakwZHX>ug2ZrsY76Lk$aWDMxBzw`LYG5L$)PMMVxs}h1*I$MgG6}&&$#q-9yB)kQP6pp!hu$&Ilr2okH2iKZaS?o<p2A$-;2E<#Jj?YaSf^>Y9IDrqT&o~5JoiBwzI#`)!ai0^1~MoKsAX0SV!JmF|I+%^j>7SwEV=%E)xncEJmc>TzFmSjIP%`EdGxOu3DZc$QBajthe$lRBG!Ol$l5m#zf6(B0&QQ^SAhM=u(f>H#pY}H@x$aZ1Q;EetdBu{vaw6ntY$KHZ5u0>($WA76oVs+gq48{NeySuH@^X!vawl;YEVs}t)9g>Mg%Jk4PnVtWsA0X{D;`w?s^^e?3olit-ZHKJRli2jvN2O0Pp70*Nqh=3#-Y)Q(h9QXLK^d4rHKk6fPM>GDT#UUu=Gav``V-nb(p|Dr#ON-D%mjFCHrEc103k*L=URW!x$(KD*Zn%sZ)f?bDfkQs`-Dw~kVZ!^=+c@cdO|O!P;1ftd$-c6F=(-;97y>Ydt#WyXiA5c7`~4fyJu{Pug#&v#AAJ49#*H5pcr+1hUJyA5~haTyzr_>G?xnh0T<Li2(eA1eYG`R<SAUCNtOVI+8W>Ibkc2yv__n?P_WQI?0JT=$~y=TK0iLbQd`r$PYbeFakOfB@Z6elPN?2?5czm~U+R{cN%nyrdM0PYta1)XJ>nS8DUX?CKzygQ1kml6{oe_j8C+Xq~DWUPqbZqTkqg;AN}GS7dl6Fk?L{qLv$?T1}6>>aNRhh#t2+qyE5d|LML-!P&N`gS8rWX%qK`%%5Gr_bkMx(Ej^lZz{@ZZd+8s*dF@kIN0afpf6}&^4=tFg&p6sz<y+`#3qSl#5QGQf0t{M#~N6KtZP26$yZ6HN+z}y9lL&>NiBCXQ=n5zEXgh6;R6#~UYP=t1gBCd6cR@08Q5G9?sjf)Gm%n2Ut=|6{Y0a|^2W#))9*ksbc`sUNoXyqlNC5uXk>^8bo_rJ?aHKE$odOx3;=LDSw(ynFhNP_l!PUOHh|S|bx_kq=vaEZINpfG(MhprAzXlPZw)|-<g2NCA*I2kAb6T35&=NAl;jTDm}yA@l+sk;Kn5slk?n!qoG2bjKG0l4Gr&_Pe<v-vu7GgpM)buyf|RI;@P&lL{u0>|_&<c|MAl~!K+M{501TLKaA^|xB$JG$Wq~f`N}|=Ev6w!UH9={aI1?S1yc}V~LPV#axsn2PY91+KYTPGx0>%^JTD(2}PxjG<ry^?)N}V;PN=zs+c$Q%%8MA|qwaEy#dTCu;d#Kcux?`(KGf6}&QN3Pu4djD6N@EtOC95^kBc=2nx2NwvR*~AS7@O@XCR-)zJ63Q7$G=S(L_<^C!W>ij6;skzNUuEabZp+<zS{+6!2Zh4A7lnPxh*GKGVuq(S#<`9-!hE-<5nwGEq4b%NW*d)un)glVUZ16Y-zXUq*b7>UPu~dDpOXJ@8O}20`AvmQ1+d;;|Dyx!konRAPhTukU&<!p_7vASMEHh+}q{nas>ZW;6%Q(CNVLNlkc~^1?farma+>g9s_%b1OqC$o)e-<7L0Ugqf8pBpV`+4;nzCjUk$0uvvz$z1z)i8EZSZ?W?}Ok0mwT!6?cyZe5we>XD=I<1G0A>?##Fn@p0r_JZ{Oby%189P`hnv%@TajgGA=K<o5VCe<7vv^!#1A;XwF-c6<Xhlldx+lPJJWVv?(C!i1{xdfbZM84aV6zx1qXD!(4$KA|44`}n%OuMxa~Go#zHXP^k>Ysju7bA2BRq>~YMt>4@kyPYk%Vf&#;0^8}@wGnqia!SgN$O+k{al_w3*m>OvEk^1p=3CqRChDVFg6TjGKr%%-=HW1`#M)>t4DyBNro){wulaRAf@b4_%yMi-32tTidn9|$ZYM-YMGB_c*4)1naQA%`Fe_i1-5-!m4LXIl=b*nHjl{U-)Wq4(!p<*LTwH+ZczUj?r&$a-Vdr!0P<JK0*sGc|4|P;O06SL&>_e$F@z(oq8^w<i0cm@~?x`NTAzV#FX=UrM?>&$zjAFB=EZwvR<3JYmx!6fqLsIL$8;g{c-SUYb3A>Svu{z2jQEfHQi=VxZq`5uR@0;?6^9XmVP1jue_y41J&_rA=z4#%I{6M|Dqw!+S%u}{~wyWR`lKaLE2d9^>jiW@nzRSP|LuQZs=RV&?um*+s)Vt!(Kqrj4ux~5LV?A>f54_<3mkuir%j!B=cf-z&!TdxcRr7xf*c<llOifJ;u(tiw)N|Mp9bhuBxBK(nP>7F*GLEa<bMKG4LXXiPN&TL!1v`p}>LN%ld;_DA+aP{<0un%INIBxifB%nlSZ6dei;YczhpAi(8a-_;H@QH+Nh#pgligB?!r-lEY6>xoSU1mL${vsQ)TSLPgRm6SC?uo^T}Iw?6x>-*{r=T*rXb&HplOv*V(I#J13Ub$ze*7m=Bh-K=$x69t<k@BBuq31G(`GTu#B*zj{C+GcNk_?C~fzsx8eq=0t%Mh3MfcHyVw>)>)?xpdM-QiFG0dCvTPD9nosv2WV>Yb!<`T-ucwioVkvppc@kv$m;(Q}eqoxlUR%g@e!;_pCU?qs58kcC*k39`x+4h7I|B2<d;Rh5h^nVDFwu0xJ^t=U0gsO4?GkN-XCJBl=$%*pG(6{o5aqkU{&ta(7a8U|P>zxglp;DV-n$^9g7)+u?@q@ahe-A3yIDgx0xXEcF=!@hBh_#I9zoAD{I(DVTFN}{tY)#T+JJWwqBupFj+#PaRdS{h)m-$<+yj8oM;9GBPk=y$9ZyyFdCk6+;xemI=UC3f!Ze+}R!|`*!_4-snii$9Y(qIRgMDq{T!j@U<2FFmWXFClE68{g3==FAo;+n4+}YLen)xKbjU=NP!z267`8aC950s)gov9+hhLaFceRu65VXXN4`5XEK(RIo-APw<u4k3tOM;2wlo_%Kp^fJg35$JL6uB*jQ8>}~@Vcv)xJSjfb!*zcbY9kQ`FNHo?scEq<L8gunF&x^gP!)6$x57AfkCUnwe)?v3`j7MZ5E_y|90FcZjS>Mdq2abRCtl1;zCErskKyT9zTXcL1aRp4Z~pE9>%Jehy!{O!O=7<=2}R7L5_3ieEmvG7Tq@(!^WO@=H4fTSatT~kH#dsdapAacsT?&a-$d2lDDXF#oX8LJ2MN=Pt{m=?stP*rer0NPslqb0zn8|gA#1@mN43Bc-#nw<7OgOQ0<IG`@S_490dneWPrcl}r@v=mmr4Nsc=w**(az@)qJr-}j23TN6>SmW)OXo^NDZtp+}{Zcgc7EB(Ya}7$)_jsyw;ntP_zzowE{QqHYx=zY%K+#6#)u<M_~>8gaQgBx=S{fKwt^bcSIo0_Vyt3hC@p_l=ju;r?fn?mF5{P*TQ3Da^9gv0v8^cGhI2jtZfU*Kk@}ej`wb}dH0JM#`^~=@NV;USJM*jgM<o7K6~vV>3iJ2uE^jyTDS@0CBm|-HeZ)#P{OO>#Oim-eOzp$@?APiF0$r=X3A%Ge3&q606_F{d_nwHM~pBOWFo%86!2PQ=2l0YZ_CGJSU3B~w~Ljo-g%L2WHok)Obm>Zh151vstm;*wKH9&M3j`E+9G>`K?T<vGhCbswbB<GBlW<N8&8pYCpK|-+Qww|>};?@qJ42MPhK6@$mJEH<8JTw2gw6wOITQx7xIVN-1*CUgM^<r1}b!j%W-3f*F*lr<$)TIRv%278H&~=Z2h_9B?r<mhb}OK{$(ZVe+5QTBmi?2-Tm@wuWNf$_>6?WFUL6}sQ`5nkI3TvO*bCPpCJOP<&&%JsDO;M2l6QxGKp>Xs6vTlNh4+nHVCJlpqgnFP&NSi5ZM6K$MFw{+q3du%v3+J5V(>6L)CS<(n#EQird{^W$SK#A!NtOBKEH%+ta!v(rC^JLxvnjY&*U=ej=ihm+hy*^J9uXaY2$sFYzFVq729jD%8cS-PN@5u=$rexy&dJmO$vK7ZY4?vn$u^w!IS~GtP+<Y0DhA2nV0PAHNGRxrW0z7JQSQNZ<&C3swqXElfp9h?8>01n2<nd?&=4l<ab?#Mtebn<@;gf0>AQlWZ4L=iQSRzQp=r!n(?77pWcwxP-5MxxBsIdy5JZl;UOYGKztP^Q}mVaMu%S7GTEwvF(EeHdUPoPRe#w46XR%zK!;YF>Eo1bk+2=^vGpT8<n;}CeISA1rU+G56QLJMLVT2U*v0HqUF9_dA<XRRn<_XjQd@?Xi)J8aTEH5;mEeB@ZCvQ1|Wx~LA7KD{Eq0*TghzKG#9K^u)neepfp|=D#&{U;y8$X3jUp11p%`!PD;5-afnFrF}MW6T2aHkCUVO}%_}GL*VVwFMxNd~=mFY-5vsa`*EPGmVZG4(0S%=EGA&hWRW2Vh&G+yCk(n)hAKvhC`_Kq@C1o${x${cMBy1A&2&20Zr^1Q%-J91CTMq|Sd)L&H^i>2Jwk2C5(W||nc3Q^1FOagsQ7*7nZd!?5O9hwJ0d*3(mt}R^9=wBOMp~b2Um`B`j?h?3f+H=6ooCH|k#cJ-Pe0;mmA%v+f+ZR7SJ<{q6DN`bV_OxmFtey{|K+3EzWQYS3k+8~Y*8KfO)n6)9N7d=dP}F+w8vZFvP8<H&5Z$7sl3(gsZ#AH<qZ%lFlp?{+(JRWk%1=)43D}U@}CLC1EN%YbsrKR*sFnZB#NvPI}mvdv1iIfpalVSnGl~Ih;|I3^`0hN=9ONWz+{U1NB@MCUx9kjW8ipG--Dl1rmPtS+)jk72r7uW6#7$0vk+P$;$E(lHc=EAac<OmI+~wYUC8?rLMCcWDJ|WdA;nmx6r8{NMTUaG0E}`82HZM82v2eCzEQ=sG)DqyU5D1WNmRMGWz|+saKw$)y)3jkkEgP62fzZziu?d&&QxXOg$~I;FATjbQTz`ybMNrZ12D5^FNp0Y<2*3(YU6;H4NX;zDcut%kpH#YJbp!og8*uzDGrpK|3KGzmwb5n1EM8(x4W-I1gK%x_V#+?N-%5v{`PTSY9)vPW9<9p$?>E_!zf()<DJsJFOATsQ=F!M%w=PnM7RgZn3-sU#q&{fu44H32J=5rMfzW-%pSy7@;~NKP%noUlh(y_j2T<<LicS5h7rp8Tt5E$zqv>fPnx|$pRXhSbgmpgt@Ag+KDLaS$%xU!`Lg^Er}E=5&*SDBk?s*~!{a^Zp24dCGfZ2<$x+}PwOK*3;r=NZgmA!gJUO2oaGja(q>x2+$mj!HZ4S-P{xGu8zt_Y?6qO9DZNBHI+S7fuO)Z7}r@s-q47ALV@6MioDOBx9-B@>adXDbosXZv)9uKda-Uz2VYzD?-N;a%z=K9E)cu|bg`8HflTbq)}cKoGo@Kjt%huqx8Yz5u1gpS+xlMDD8>Dgt%GOx|0v#s`3<<9n={Vax>g@zA7C^)sloi|#P1KI-lvn8Ua*a53vs<OlR&<=<wf1VG|hHy!Ws<xwZpN(76pCi>uI*RS{n~C|bqCABz?UbY{^Toja4%DoyCfah|G8`oBoJ!l-axVJ&qq(B$fy1dY#cEDw>#8OmFSXMcG@;3ZM~|&*QNhR={^doomg}~!0|~CG`sYxV(is{~Iq1bs)ojw^t-#48m)7Z}+!gItN6oJNdv@demJ0fRFpb>pH1Alf6%W*DGL0yT^qqbgZmH%83%&K_H9&&2XU~*Jcy)Soj4Z6Paa-H;Y-D=dk;)+8P4z*;jIQT=>m8~qRvg=MiXMreusJ0#&=PU#WH|bTo88{VZAH07WQ8pl%r1SZvF{t%UW4b$o`PM(@?s=jtRs8IdL_r9R`G6xKp|NOR|nASb9_;ihLZIoBT7py;E%1LBIjmOo}V=1Khm~W(}4^&tHS)`OlBw~Dg1fv=Ar)7Fe9Lgv#zhr4v;UH)_=@TB~je%=!u=4ysFUEDh{SkJE)6kp_1n{skkm&s>STugMo}kLAB?nQ_qvJZ!|odpxdetrd2PobqonL7J)Q&)kJ6hB~()?tZ6$T$fFArPDdawB{&Ih;Drd&Ki$k*m)@r@E4@`|rE$P%or?%82Gn<{D33j&|C<bt7dFvo^w0#A>E-Wai~*|7M`ti|wxB(}IfDbSVs7u-n;xBeB&V=3G9oM#=zqbTu>IEgOmyI6JT%HC)Sb_rjS^EZ_Z<pmRXmS@<QWKL>^sFX)p+?GiFb(!^2DJFr8Z_^GEiCDd~`Kz8API@&1Io0Bs$I>Qx?zs6xSw|OXN-{T{dryCu3);&vd~-v|uVm$g7dh!&>DCeoe-KoH3PLH!ZWt{#6@fb6$Qf>(P!wVJ8g4v$;-kb2_te)zcnhwyub>{O(I#;rrHn^KAT8%(<9CusCY)p<N+H74H0uCu52DP?wNcQ)NKmrif#KrtxW+DR~XH-naLeC{iDhdd%5@{+(6o<!W`6m%S!3u{2!>%wmt9-O6&;kfJ^eMeX?@rne6OyZVwOqe03N@)5)GE9g7<?D^TzWH>#B%H8V*V_Q(pj$BM+?{8x6%vnsD1Z~X7B*N6}w2hj1&s_LgPx>s7EF%!eMp$F}01HauN|BCTUY$5gRa+Y&PoXlO`MG8l&(9G?n4cdXWGs;Iur@SQ@@H4<>JVc2V}3FEFg*G&WO2AU8xll?XMXpYM=b6%41RH>MVdt}oOv3^Bou*8)2m5|F*iRY*sg%-5T4pvSDy8((C*oV_rI>mEnv;Z$Y=gh2Wu;CbTR32f8(=?i@q(K(_9J({uE--L34SiIxK_w0mID5OCbr)NKTUnixh$Z=95x02^j)hBr$aKavKsvp#g^jBk5tHtO*{ca@u&(R8`;-KuJ#^69^axHUjsYxDqdGGKmrY5#N1R9Z73w%^ZrS&{oscaLl~M)aSYcJU4$D9W#W+GYhX1Z-&yhCcReQA1_Xt5oVucdWG$9n%cIW#^Tk4Qs_Dsv)1MCe0X^yuwvHHQ(3&L_~)G_UN3FQ5_rT+b%}88>1=Y=n%JumMCOmcD;k-x%ijlGXI<!&?~S3>rJi(KA6>VSUN!y%q4e--G36)pF6EYi@SI<sG$gP+Dadt9E}FEcYXxR`uM?y0eZ~7jKrGfbKDfKX7&G!?RGnGwrj8O7jUM$ZbBIJ)&M$2_zjRAv<bYdVCZ>mM-YU+{gC3uRc@cn}wBZRtuT~&o=2zyHMHKVlqt9n=-jCkkQPi@Kns+GGz@ud6(5RS|#Su>`nn}=c-0kad+bV_Ap7|2mkcIW)RBH6JN#9&jozOb@=FB;uOT2Jxe{={wPj^O2LE0eTg)&jtt6{WcX1{g<X<2Hs(-Ed}YOC(-T%^QrKH%{|Y4Z2hdG)7CaQ-PkAYd5|yEq*Qb$9}Y;QUhsFc^r|mVHylbL%F@2lk6tS7}=~<b#(pGn?S_+{Qp=4P&Kk0f*`DDO9GDqXjw?2SNzqjb-=rgUf{hHel<jN)@+04QEaR$Ge-6o0(nz&H&a_G@JPvu8}soX0fl=hogoCLwI&23t~3^G@|UdtKcU5s-8v3y7u=JD&1u>dE*n(Y~ia~Jg~o~B2`DvSU)YI*19Vn%zcr+<)D0HUWMdnE?-H)5B##7!k5LBmwSB_#5~}yz4UAhU%qxWV=uH}Jkv)^bcI;qHVfIkP)VsP^OPd7*gxO^#|ogw5*y)xV^9L+S*Uh!MUZR0IK&m>o~ZHkH{48X@=$Z>^z1V_PkW;DP3bC7bl1h1D$~W?G`C!2B8>|E3`E8Qu}RZ27IWLDZ!Axmi#lOYDC}v4to$DSyTat<3K4qDmzPIkW9+5cuR)6jmoOUh<xN1AcQoSQ{q!2)zOhWqmmiz*s(o2PH^cK<P+UR)pbF+U$G4S^Pge>&bNa*V+D#og!p;1qC0n=hR4I2Bi~syXvw~!w)GUJp9Rm(=L#7h65Ju3o{6$s@5%b*F`wvTZc({jK`rz27Bzh`xceX;y_RCy$^MDHz^IJQ<E}?%UfTgsuHa}?cTKCu1vBZeEGB7{(Rok{rvL34i+X*iH(%J%^4Ux=Fp<gaezBuCnWGFg<l8Lj8Nrl7sny4YKY8h-dh9bbtBC+poh7S^;#yp8_Gl-#eq)X%5zvJ2wfoHY1(H95}_hkfxJ)cTps|htlew~{D;<Fl?mJ^P;zVX6BNO-D#T1_d9N;S}#9c$l&NLnESmF?dU0l@;H$gcK67`ey(b;?dZv>tnLJTQrFS+(u63k_gJRFq+N9ej}y+bfDrqg@X-1=OoW%^NEjR+2ZX(1vXWa_}MdqSkC3nnUI*IHfEYCCL-twS-rNl1mE?W@WgegUFH)x!!E(8`qc*S0*^7&qh@P+(XZXlQQzr@Wn6+d#fUBZ-2vf(J4rs+isAGpjO+}R-S$HI9=!s%ABw)4-n49Mv{e2qa*sI#_L;PBcDrg*}*0e_3ZhBH>(pQzv*nfuARQhFU63J%E7e$O1%iyKO<WYno`v}C!UaUmcj^`Vy^&v92FY%0URTfm-Sc>NV;nEC5dp?fC|Cd*_L~seI^&jP$X!I3C;HA?q~{rZLu$q)t{Gi2cRx%JHP-z;tY#p+g9COSNetaed<g%)ER^KrcB=&ZWMMeRllSyrfG$g8}mD%X4S=NC$f_b<w{q}(Bs`a)gshM8Hu@~t7ijfJ6{a|AQN|A@sI~pUk@bZ1ppdR%{8tWNby{Val#hJKO@(Xivek#{Zp}IIQ9xV|JUu_#RDSVm$8vm1@AdTRLlf6#nAR+)4IwY{<*1%r42O*EgIQPj$kTKq+5wb{SNx6TL*r|wzW0oOSdB-BaGL2H=;bruf(3M-hv2#+Pn}$Gq6JI%EldV%&Ih;Jx`h&7F<mBP4dmL<;Aqa>Y|-5VI?V=dA5C6e$g$FmB{6nW!13gE6N2`L(xhO+5HsJwDxIL$I3e1_qGp1*RZL+t0|D$qCN#Vw#^8rvnx%bT~y8-fXRB`e?}w(yG6C<fS)PT83`^mMvtvDHnBf_1M7#z>h(tDKoTWywl($8q2%kyoNMl0ilI@z4zm~8lYR`>8S$|cQqC@A4SEk18J)zree<#6R8G2vBB#+4#Vp}^<v&XA7}hUX^Mo6u+6^;Yv<m=XN}JV61-zkSGte7Lt=XE{%L>AwLP9@%xhiavD&7;jcw0a%4ziVR(We3lXj=^T>QXO)+q{aq;i-yeft`1n<EW(S*$n-1?~D+x*wm4Uk%>mjnJHr13Pm`Q?1NoTPvQk+v|DEu;|<%b<KrtywsZ=+Hm^Ai^e)I?0=u&{?&U9stwcgV&Qa0*m6k=XKGyR@KtX3L<sD>yQKVUsFJK_?!=*7MJ_J%UQ$**KC9FPT*i?qsHp*WJG;lC2NkFaO%fuw6)jbv6QA;Rd>ex?+wKc^4rd8p1t}uf3Si}TpH5|B9Rn(rDFHv@A-+oXo*Vm)2_c`#7*noHttU2_vj5tu?NA6iRn9`Kkp^Z3{56!+Gv)*{EfS`<IUTv&f^RvkMS6zELuWP%Bf&$p}J#^L0y<nkrHn4<lHL^!_=OkQ--xODUBA%*$X*LXtd@yP6MV?PlBN>1Q?r602$YO}Uwiii_vXp7KRyj|u(rD%yFf@Y|@?~8m^OIZ=5DJZY6dkj(EmBpcOH`voTn*ro@(`j7J$f{LBkJ6|N{DxGfcSa|#+h6QdHfYgbA*k!jI;y(n3b5|Tv0+BSgd2=BA{1-3wu?d8;+bW_)65B%0ev5YXyrbI_Rb#aEQF+J!*guu8mbf!?Dz^Qolt&PB}&}-06SzM5+g}6H|3ciXTX17U{D@gFGpd1SAUbO9XuT-uv#p!5UHHZzAGSGBR+D?%sr<FQg+4n%x>cL?pC{ntwX}Lfr@(-E1pqd(Pz-0o*UGCjRO3;|{jJzZr>)PM2@KsemTv1~YS6GJ$iGpe+Y||GR0hf;Q?{<7eQ^MBS+6;tll_^rx{Z<>79@T#7{DxGbLo9YQCwmdcf?j7c)+W!N=o(6RYQD!ae#_<L(|?J$S6EiOGRNu<>Aj5~!LzQCqfP*(e;)Raa(eI;wGERH6Scsj7yCXC`}dO&5LY0)fkGV;F}fx7OrC=Tm3M07J37pCOA^&ZyShkyTHOlJT7zrV|h3R1aX0Xd4A)QA5>Tp(WC0}>CwFAx#Jg{AK#Rhafw$DqwSvd=`)7pE3-i0nGVzxF$N`L^9(C~izjd%oXvtSgXtY!=Ewm24(L6!<H6LUTHh;m98@i`~!PSj~|?z1>d`o6?+Dc&fx;)wDq^hjqf@htm?FR-rSmjeXM>kB&W@&&p)!{SaV}yk+AzuWUQ?n5r!>>A=XMI}m(2dsva#1~36;7`e0Bh{)=&4C*;Sv%b135BgE0kU{DE>#y&JC~(x%FW#>J6co>`;vcJjP_2O64cc@=2OZn24e3qeW!9D%&oEWeioW&DD&Fy$Bir;`e`0S+TL;9=Jw>uZa|OKV;O2_wpIL*I0<6-C;BhId(hkg>pihtY9wYu=&eN=)e!yOSvb&owQXfM3RH8sT`+Q+X04~;M>6G_a&d`ZM1WOWtWieIem`8yzS#k|3$)ppj77@ffCICh>YXDhD)rV61D7JXi2@qcqUk|<oKbEi7;^LrSo7oF3RA6XC5xbh}2#Zr%P1+57MWJ~)>tX+uv5I3bF4pUu>@;j_0KD?*BKJJ?!g(ik^CG)*3aL`&8gvOyU$P(G&+VYEyQiZII?!Lv)UTlgsrZm`GsNSQm2K~=INr(^bPg{hYj8-E5Y@<@DZi;c&uwO#9iFBZ1%gOIb4{pd5me++XwPDIr!insOZDD*icuG}`*;c#VIjp`k{TsXbFGR}x^SkqT|u#eN)a*MBC#`iDWEy+hh=7oqPJoH)86N7BHvQ=l&5c-hUUUrO~M2<?!9$^R?LcbZ@pMMuY~N0q#~~_`@C_6boH&B^2;p?%-BGcL0f*us%bt;*58#K{k^&?7(le%G4=+2RqXk$a*lz`9Y34MJNY){U)wuji_%OJ1q7V;JQ$2ZoHH>uQ4|uZSycbeqPeL#3bB4TAy)WyPgt)iV+|T4kzqF?MbNb%0i1hZsGZ8f{MS=pf8%g8MG!aH_eRwy<wIu1(mNknAmCm2yeq5t#XwF;p`AHVf&a4DesS(aIero(nP?vWP~rvHIHl(+xCMa#@5?HWnA|B*w<b)u1L%6<3a4|$d2H@)2IIg@trXk>F#lUt`+?FM>};%P)FY+J;{q;)w3t!bRrG<auRBM)mSL+kdqNCKnpoD~c<8!)9GQ#E19F+d=$p?0Q7SKE^A#KYvfO;#SZGK_DfRkZ(puXStHhc=^GMOe=%bFnjKK`UIe^3UU<<)IOyhw-dQ3PJzsGibv+j(^Op5}olHBnXBeLz2z;B&&ZNG)z>H>eP&5q_~@!(<1kWNkPD0`rP6Ss`akIgsZDbZA-G&7m$#d95{hK4{*U&W*!=lZrX&94v(D|@8R&-dj^kU<~lL=?}RmUqtwwaBq0J+y0O(~MxTMha)pL5(i$qdxV}n8=loGQNzONqO(lC%)@hl~_%;yxaCKHHw~z5~RY*u*MzXD8mUS3&+cz8>QUL4zXqb5kRkbQ{=O6akC+p+d7RP)lsTF%Ej#<QG4p+VLVvl3TV7Fj)lefTE4tw&<@-8GAM;|*!{!Z`^QY(F~zSGRdy7i`cID8_(4R}!F?Yd)Sw>J+J4Nukdedfyt<wS>n!$WoWA<4x4Y|(v}IDQ*v%ad?^jg=@zg>};?3QEZ=Fn!PR5Zma#wN$5B9xZ9u1e%na4k>olh-`Q(CW7YM;67;VE!`_!+i!;h_K8HYgcTHLsfzyyA2Nap(4_Dg!N}wIz=SrYSmro58Z<s*88h6A0=O<tVLEeiDkQ35Q13L@=sZK2I5%)=zdg!>jxj#~Y{C`a|MahbbR~vUR{fY)XuN@$sQ})D=5wSNsVbMl}p#3GCE>sKupBoda|V16(!!gt~!b`<lta`apA{2@ABDa>7w<zht(GMJi&RZ+)&Sx+~Mb1fKxfj*5g*F;$`v0;i&vw89h3VAkrxJv9&t9c~vGCki5u5YkhxfIUt1e@00IRf0V#F`$#^tr#n1GEiI++k<ivQK<lUM?(ikRKld9s#667;`4N0*kI#Kn6$0UWB}wN`&(Uek6nI~vC>eOJK6ojZWS>sKWWE39nH5dx$7k;xV_!pTX5qapD1sVWUKW}=e)!~>uLFA6JUP@7fDsmpo9Lk75xqfbsYku&7q=>6Bwz3JTXH&9EA3?+9?FBT_R!eddPI&P|>kEf4kBCIJanN$6)t--_+hvqAVS)KVV(O9Rf_Q`+Bm9(=`ktrCr}s)8darH)M@f@U1OzUA5eaL|`9rme;$=6(ieX%&1(|2`y4@cwB8+;e!v}R$W1#8Z+2(2+t6ZCY*p#NALnHH=TlL1l<K`fPw%ua@Z@JeC9#idFmCYI_s-{0`I0<<qAsB=fu26m&kx4<#<96kPx8G?Z+SYd<gC`DqA3Njn9X&ZL&4DKknc_MD7HBQRZYrB=v<x-AXn>0Mb}K`t~Ke3*}vFp*po)>^Z4ZO^nZEktnT3$i7rRWCi`}i&&GoT6uSHkc62fl3K%jmw#=<eO-trvT<HoFAyO~Wb)Y<zqT@~gdrC5O_|1)&0s#1$XFuy2d|gf58w)nIT&+tm4;BpG|-c$gaK2jH-J%wyhuio4sHcF8^pw8>}HD9cp)hFKv18eP{pui2Qgf-7JR$pQ_&!z(NvZYv;fe7Z?k3=r>2yw0ZVTr{6BFI5qY3CqEU=UcucJm76~Nv*sJjXLHSjxJ3z4vyIq(M$`*0bQ`z%KqQS+@%Lm>Ajas)S{RP~b9@rm}W_U_M=}S!;&k0SXo@BL96vE+)$$U^SL;O;4G@?%#CFumE<XthhL;?~~B84C_lMm8QXqa&d>IiZX-mG{sxtvDQpt+_ERaC(oAgyES6S@NO=5p4!WF8G^1FnD$%mbEi*$Tjsm;zLx4nZ)JVWD6hTA)mMVp%0fUJ{QY5QR}FHhYNOp=O{40S-}?ju;{AwKNkW;@Ti>*E|(<*xkA|BHW-CR%-Y8b6GeKU7IAX8B(OxpzBG(PI{?CbUv#9g({i6BSU_-`AF}-Ah3Iu?MH#J3o1HBk-?XZEh<>mS}@e~&&`3^)00z5fHE!s33Q>ervPv*Hl{+$2=~SM0V!8Uoek(42p`@)gFYAACXo_42a`8kwyO-JE&8f_;zUcu4a^ClCe}zUm-6<45G45r6k^qRAP?a2;4T+Dn1MpfJ5r&~RiLnr{=~wu>ml4(Y?zQ-A|L_vMIP@n3_3HYX)U(R3niqd@_$itKz^S+sc^##&rEg}d_Ty_VrMHOynCt^;>d#jqHVnkXO0vlvIbx7bGhm?y_{?hDM5*tbE+3OD~R+#ETWC?&ioUD0$T{nv$yf71(l-hLcvW7WU`8~HQsB^T8X0-7M4#HxyIjw6iaoo5M!>elLD^yP<;UUqSFAq0PcD!IdE95v2_=%AkF|ah;K9s!*Xj|{ENCI!i0xVP0CU`e=Pny2~cbUu>yVO3x65{sDM3raa2e7naKKVAK&f#X@SI|=7W}ow^ozOxl$KU{KZkg<x}UU4P2_18mi&soPfkAlwRPb-5D1f-Xqp8aUqgCi#LC^hHn-=eRDZ)h8#Iw2;7q(KS!QTO~W@{=N{*_Icg2p_+a+zsX4N?W$9>{7bg<tNxnIG(;A+h9)<c1frp@xmb}K|&FP!bn~95d=|@M5$F=yP`16f{9#b&c+L&_|KQvdadGQ9U^WXIT39>BSjJeqDjtI7y4y%DTRptMXA6UbZf5tACUD7ap!>j)bl?X*vN$sZg7(Q?hTrjv9m{^~WK46wN2uB@Y%j@YlNe{mi9pKdochNK@{vZJW{@i%R77u+9+xw9Lut)-~4;zC3!-6NzKMKB-b!{N)jF@v5LrQQC5ml;v_I5<*7h}hXk<eNUkAswZqVJ8G6j{Ppllrmd!y!km)LO^OBS#eVOfSIND*k=%#T`4V)T1vXJIz~!QpgT`J4Pa#Z#%}f+o{|BoH|2esuq-?>0yK<2=TFf);gVg#Y{&mdTLPTaf}x(vc7XRqAUbxJHXw5uLNqP>jhV<(xU1WCtw+9L}`0EzD2gYMBfMN!PDhZ@Y2quNC}{oEHmB6#c=*gj-GtUVmLOe601yK5}IlNxpg`kE?QPIWe0Y3;AMrECzf2{%{xV0+OBb^6M03bz-!XmzPy<Z14~0|c7`_l$a-blPJ6>;RdxQj%~@=h1@wJ>^Y<zVfOlYRA3a{8CpB4eAwHI*T1CUBrV~WU4Tp#3DQJonmahIhwwk2T3E<i*<240jrP3mH@%FI&#c2m&Cnl)cu4mTy+WNWa!cz7CKVsi%K1`N$n6|B*P5@qb=5rIk;=)=3(ta?ots5&?0LT;>KU}wJtV&myhEM2qUhP9(s&8t%0|Wo{q#941I)qXHq1t5aSx`k?OVUq#<XEa})w8Y$)C&tvtb+<EWN(SR!P<vyH-P%Ehp?m!Lg3bv>ym<F5*)m~jHAY7bjdx?{jtfRSwXZ`Nhnr$Qvbx)Ec{F{DQmJyN+D^*O5`=FsulnZ$yR<-wbYpMeM*Z`NxA|*Ax?ye7Q@9(@g2qh#s_>c88JnLIEZ?eE0d3r6@bx1HY1WL3$jY2GelKcX$kHqCZ#fbmO0|ZP&vTbvRacB!hYzHR6$6EPs*JUibbNTzRio#@cnHQwrmsle!qIV*PjvLw+`_EDvzOXLq6o$p4A!KX4VO+8TFE@<2&;2j?-5^xPk@5VSbtpkRq>Zt0-_&2fYfg@>O?bTOSD&^a%B6<8szqP9a2Ax4oK<uZBmA$Nli5^L!kusEConLsyiX;{b|(Iz;lbB&lCtEvP2>o62zey2Y!os8a0jTl1lpG1&dwR`fuA(%TuocXc`T+MqHt?XR+L1uCI6NX=Swf;b8T=!&VphlOr%VUzxN37FWz`H3!I;l*B=F3sl?|C1ME!t0LfwMoI|u7G7vMD*Fow7v}kTvt#8+t|w&*pnWFW2!1OvVClunKBsIZ_Vaozo(f$`lM|y^Zj`5CF^Q?dL$oBMV?-1vh(UAx6=^?C=?D+QDDm#l@4Lv-~o|!=K&pKn<jQ8$0vaAe8~p+pv^tE%|IeSi{p{&)JLYQHn7@E-sADPL4c91gKd+|sUV0w-ShEPZ5Na>9*-Sht_ksYQIR}*AuV4#Q8-~Of<i=-?rMk+<YTG`T%52Lp3J-^GXuS&hNIc_(x)nb2$3~`rJcO@dL(d0v|JmQf=nnIR-y(WmJYobPbLmQ$Knjzs=#n8{fXlc37oTMax-PM7Yu$rS`NpP*7Zp5eq>xmsp^&v4zm8S7|laXfZW7fM@%VP3k+0E`Y6G;R@zSy?xhTz0PkYfO{{rzI?`H-FQ&&p_hUfuGlxZrOnyA!6MKPJwfghGG&Yb%WX%WVYb}*-4zFj%Rg_4UJuI<S4B2EX+TW2LOzOui$1JI>;S$ik6`gi%*qw~0Jf4rPucf!ZNtRwMEZdy|RNJYNLt{EhLtE=~jOj3(2ouez?Z&7W))}m-%o8Lqx)Oj>8`Id?NDH?lV-_c>4LAW*Z}U;;YdSSJ{$Jt#xk`E2H@{Z7@MLywBa9_ZPhegL!jxJn%;;BPAZYiSV`hqpUt4Np_GBSC%Yj~4TU*K>1BeF!^9RuP<BdXL=!(h}BZffRTd}jtty`Q<epiPe6Mzz^gVc{yGrk3ZOYgJ{nbUo3SYN&HblKV*kds5FYR#IPkha4mRl!e~JDOtSInK#yt#>ur*E!@aWy8p!e$ycb*m{+SQLOGX8Xk?Sx>|f%wlC+ef{5rK^|fPyca@4?nZG}%Ln)3gWVgD+$cmB(A@uEU%HgQTQ8Ap<O28g0G_i9Lqm!HY=qOYNEfzk2NMP%%CsZLV@CK0KDs7YETUV&;`6jmxCs(t$y_4w$`o2(aNtCA0tFcCPi%@8th9;ZQuztYocncjCx0reM1ctB0_3+>S=Mdv@c*B*fq!kqodff$E|Dek8YIOU-iSyFxxZ4)B=G1qecwZp5yBMARy#-0-UOtu7s9+E-iKm;h3QE8Tnf-lrU~I?Y30sVKs;6c*CtdY|k^6U=G)AL$HqJDrMt*--NolIrGIIJDtCQA4J*SXYOY^l#$9#y%D;%9`;xi~<?!D{IICZTCDDoF@Q5Wo(EkC}r3m_XtnZo7F=D|+l8;gsfrxNt^#vg|D!rq#mox5$X7k(KktzoLxwQ3>NkxMVZ9(w7v-tS~F_G&2qIcjd8PS3S$^7r*cpgwp#KO}mZSUJQc>LLxT+exp{{(h+(nd)~`@q<-BsHBiq9t*B23-vVD#F!Jk;45658OsqVqR2M=s)|T2NcK-_WOTZ$v0ZD?414G}*-OIoP|rq~rysUzYD3+#-Q?`;&DGu@BK8M4mYQ!Se^$p1l#SK-C<pTrNs9-J7$9L8gpf`-yCk;eK-wz<bHpC2ZmKG|#5JMk!pNK*bU#ciJ&d_AC&D8z8DC#p5itdp7%x;N^sucdsRZ^-^-ZalGB^4~O5h9Y-5NcruCF_uP1H7Wt<+BSR|NkEpyD7XQG+b96!xgnOks;8>PVoIN<_j0jF&_*9cfCUhJJ$x5+SBsXPO1ChuU5Brn#mY%8-Yr%p;XI2<@Am#QeS84*_{{S73Z_e^3W4#4wIm0rndx7N{H;6-f_~HURHR@v8Oa#gS<L(J=cgXnsfGuhH_CwOsDw$QD%Ljrkj=V9W$c98<>k=z}qU8y9so%Gzriu;v%2({<(4=n>tDexR;-RWvRPYGU~ihW?=fE1Ym@q!wolg60N2NnZj0i!(3iv~RdAp6kuRIr2$XD=y_)cXMWiq=ek9;Lq~jfTy}Dxey|br$PxruSi91ET|~i1)dL?6y;KossX=O^gwYJT6fO(ISDxA1UXw!a_rFou3ptyi}PuVC9hd039%i$=$vm?;R2}6*1Exq;nAf#LPFlLNqM$bqM_`mYOD|!?`WN7?>W4oujxKzY8CsvXA@kL`peiZ!|Q8G_4RhmnyQYw7#~?L4vs_RfOQF1MUBH`S=`LH22xYa=G&_qDju&iDws<K`#sayaCl`*GuW?2K_F%{ppx|w%;LAR*&#VaB%Q|n5#y=4vk1|(R@BWmSI}a-B35A%<hY35);Ew~<7kEjM)c6*Go%5#`<<Uy>&~aIpCv$`II+8&kNnbVe)LF+WVYkO@V&cbsr}ge+UtaKO9PiCnGkFGA&vkbHi0e;E;^R0SQ-YTM*z2W6Hv)yUDBuk$4f2*dYxQ(7r=3(puvbr+_zVBB;17#EfX}kSkgy~WoC@E{V*gz&3SELrtF1LZ~V0v0spEB8}hj9VnL!t_*ec_8}t|0lArWJ(f>yll8O4Erdz@kJ=tOP0sKoxw$F>3ab+TdPa_D^Jkiz7j5G1Nbf~l=MU=ANjkDcSobcj?U>cz}z}li|(E(R-t;X|{o3V@{;u!<NDv3ph*n2BJT-Jy4GyO5WF%AyJ>NSRBx^s+vfi)GStNnIsX!rEG_dq`)ExYLTapSA^l>A%p4h%`8kzF5ft${`GW4(@=-=lhR#*#uMY&HA>$tf%)*qUj-aq#hQ#$BEdXP35!r@el2-(nnWhiZhZ<kshnL&l=tXdLnX{g3}cPP76|xnzGV95%oY0qO}Yg>p;cbR^!7LK~TQB1xn%d#F#K-@*X^Sin+|Q(7aa(Uz<S)I?>(ib2pxqET_aX3c^<g?mv_nM8nu<3YDWEFjr>Q0xQI1e2|S8!#6O#Qt(;v#HHCA;fgcgwhsm#{LMZ%}*7RsEh%q-{OM<ZYD>S_g+Z;gTPn3-;Jw%rC=&qGg9x3cKX-VIX>zU<Pba|ps32WcULP#o}pFb{!|!1Mi#6UY)lYtc1bM{lpckI7>-T`CYU2YD#XiKE+}D87%o;Yj`S^GB8#dV9rb6x{?WVua7yh(;~FNjo4*+kL#NSrF!NA50O;dj@AZ%{$zcqcuwJ7Joxo7}btCK%i&MF8KOMdu6XKrHZwZTLjUCM87q3i9pbv1&#?6ClfKdoOUot5B;>p|Ze1FV*W1L1LGaA=>=J6?FmJ)tJZJNaxV-CVCYG%~KfGB_qNyN!WH2@h<h*v07<WW=b%;MZLK7I+S6l9zM?I~vptQI6ISp{h8=&V#gN$F_+qa(PbsA>`ACPh|p9v|#G*ANj9ydzN>@w-vY2diG=An{EEZWnwg=wurm?(F6hQ&i2Ij2Kp&G`ciQIVbhxN6f3Q#7w=D8AM_9zJwZ9zqJ2-Vs8`WH7ygFVA+WZrqE@MggGD|OHB&2fPFwd!1Qpgl^PR~KN)cajuW9)yGA_<`esEIpQ>`QJZUMd5Q<2M7gMgD$%KUxyAN&%5J*XS0E;IUdp)xN<k+I0=X2d_yh|R4rZRE>k#x%%?eLC|yl1pbmKO8B-D|uM#+r{e&F-fxvz{dZ^_E!bpmE&wP5tmJKr}emJHOGZ<E^VMuDRnQPQ;LSA?txC8tYxKx_HL~=hZIa=8o~zWJa00BtPZ%)jO__G{;uie!&sijfe1d#7Jq5KBD~6A8s6A75Xu8<>uVY&|}eiJ08_@v(!=Zq|pi9-iWq{v<wbHW7v{8!lY&FQ0c|^=yvkvJ_aSX05fId-Y%CXT33^_d(al_QPJrpjsDCVBS3xS<Xh#zj@bvz13;o0Cx=b#O70*Tlepb%{x}`txNEfJjhmXDUe+%Z{D%ec>wTm1=}2BhZIp_sF<GU}Ls;(Tx4+o71c72rD7nfPVDRk7Zh{IHYp-OE1yDoEMm(#8cug2p&<Ii{nI#Kh+eBXp+)Nj49grkFkW!ErcSQjU$I4pSA__H;lY#M+0_b&P2v3(5{ZGNRiLV;7j7ngjRWZPN`)oWxafBStpq3_nv2OHA;wk4tRcj?_^XTj4+3e&-JTi%DRO%hq$};>-HD&$A)4Lvx`LBl(_v`&aTup=KBQ(P!ETm`#_#8cGyiwffbEvKse=3v1gA<Wey;JN?8q%?d!KuE2vYbUMBdbN&i0Wd%KI(ozo(7-{5e>j3Q%(<*6Ol!B4pis{qagKDMBW>t7E&NN*gPDTg2n(;%I4<P3kTVi_Zr`|K%eo+_XVG6?y#`6_2qThY#;9<=6z-S8c%3(VYfICcBwJciIJU*Y{F9z_F%_sIUU{{5Lp^8SyxHI{c$$SjXsF7hEj0!ej69Gl$rKX;l(gBeo_*BBo3jt-RN#IXfcxr*2AiZHQzLSVChf{Up=GOFPiP2MyD!!@28Esv|yyNm84QIP8xH=@`LhYEM*MpG;6lc6aW>|JqEMD`Uxl{;`@!W@{R~HkXo)>JLkVlS6O3n;Np*O=t6L(<_E2B$2Ya<XMub!Qhp)zi;d&Pi%XfyICG7Q`*`|_{jNo<hX+lNmD<n7abqp|@+pQ*!<q2MYA`rB?Dpn*v`_8YL6~!c#)D;*F(05_{8f?^HD)_zV+C`?CR8@A;dX33Ni`3OX}-CB-QKV;9Jt1G0dR5qBd|C`m2@R?PO3#aDh`eFgZ&d&un@24*ub6#BGpoyGxDfHEPb)ptpYZuJ;y_V3*KWfsV@fRJO?Z5EsxKZ2IsV;1SU-lB+F)!8;!i_^wW)}C{y1)yLmf4$itF`*PbgP@E+e`+3&X_Z<}4T=6_m&GZTb05tu_6L%?`?BxPL6BZp>UBK&Dib~dn9h&8=v&Yjh<^2a>E*MZo~opNqX9aeqiAVw#GM%z1;VF*=w>{oo4P|huceAs-L8^^6G?TD)}Mv)S~9xpEZX2o-piodC>HeY>xZObovlv_U?O_syp*+k;X)Sg>T!Q3hiMK+DQtnYTs#DR}gkLQv#CUz*5tHs5PUuk5PJCa<c^?)pOptlQ5W;u5LI=x8+n_s1=atmi)%svc5QXBjL(1g%bKN96~iT0V`iG|{<C*8~)(Zae4>ZH{5-z=9C=PCmoyzm^khK*<^xt9g$MJ?URkB*0<qpE`c*^@q*F;76|xELQ>Rz?V3HcpIIG8KGi9Fp+{1tP0iPuLc8SA<H<AzUm^empuBWQka0ApPp9?PTT@rjSIjh1KWTQc`fFvyxQFcdBm4A9b)jWQ71`O_WIXgK<&E?n+o9p<B1ZZ8<-`ZDI~Ua3l)%hXa0>g-tB7=?DD1W(_#Y#K7?K_ew4`l^$)R;}jnzIyQEK(!@Xr<1;A8us=k`#Mb$A=w$VgZ-l32ZmG6yb+i)i#2Z8h6~eg*P;F}rnbOh@xpI2cx5)I6Zx=79HBOB<j=1T-wk<D>?W8LjpL-^SQ9Pc+&TFr(V96581pkLqt>t>hlkjFsaV`3$#}?_<ONdl`5h~5O2z$x5Pe!**PPbf4Cfe<H7s-woPcDZtL5PllIMz>1J=6!gM&|kxa2HgnUYcA9NpA0dNAw;OyCYB_v@V7!p%y!s<ndl43UDs*IW=QyEM4=cw9PPbWC@I?qVOAfEKgq5*ajmt2fF&HgEyEV?29lT+FA%%>}+npj8Pz5)6amJ8!}Rt<a3xym`*`?-Bby4%Yg`=$YFD5;nUM2@?4QwA_J>Ogh_MDqJZtKQFVn?b*0QdIRunS)S}gsp9SHa%itT&mFbhb4^~1Y=-0O4HeWgwxgba5g`|M@dNwutB=sh#65Hd294ol)yE0M)M4ejd<K|?Bu$B^Po=;ntI$kNmepMX@;oA*d-6$xbqr}l<Y9{uJEJk3jbd^ix*f9bN)i|+f^tAZfdLquQ$naeEgzHh34!6T#wQpO?pwOlfuXVh_*D^FHK_l_fmQQfmno3iIC4wYUwb{CV%}NrhXeZPD3PxT%2&y84lh-cIj!!PWY1uMwsT2%yCAcnIUtUzQ0&Rr>x-O6QERjBNbP*sKjq|M6@2ZG&ae3z0%z?sIddipQ_2N;hy;HhX*q$Jnh{Z3hlEoz%Gx8JkRMO4^*?*VL>Pi$-8?*NgwAGgvl%!f=BvICtRJInEOR%e#)WBw8=DEBLgfRm}9dSB<ru9|r1aLo95eF{41iD~rB#r~y4e>V0nJ6(p7l>kj9_YV5rQv82P+y%$a*pB&>=uGPOiAmWGH}vAAiP4*G3w|O(@G#hQG$u`6uLT9g#f6_g}5t`wWkD)x=DP_frKv=<>cDHyb{R;u_ND-!Uw{q9q9#udZc2l6yXQtlPn7=^Cag-feX^&8v2*F$1>s3^6khcyS%M=0AdkLEWnQZ%hXd|T4ked(1sDIte#x+X|rfoEAMNpU82QsT8l8^r7EN`J!+tSi3t`m@)%NLh@R}3M7x$oQai=jA{<j(2I4a{G26M~XF|O#4U@^SPvk3gO9DcN1fo`2pa0=8M8j<+zJWB+XDYjmO~LA>59U!i(;ysYMenW~lgO;F#!6a6W}wz+Yh0rC=@{j<U&_*j(j0040fn{A2+?)gGRC##09FNSwGFh8`CCB5>4}3;vB?MiluksAu~1Zt{AWO5Yy3}7UWxifR%w_R39PASN2ZC5v?XO5#5RFD5v{{z*K9sLFi}D-w`(|?>3P#;rQfdvX{WU=FcyEe{Ql{sIDR@>J*SsP4z^ZLo8tNt|1V?-Pp|DMv~`~{GftrR20}7y%%Yk^hhDm&SGy!ed2>B>=6j`mX{pSU78J>3Ial&;r^`Q2oGqVoUmfF9l2y>3C-73wl%81r`+r|Bi>y_bySN&^JryEDhNjajb9Jo86i9W2I=+J5w&L|R+f=xmtGUx4bF&yp2a+L)a456k)XNK9s7Zl?8CXgz6zTgQ4!D>B=O<*T8>k;RNv+m=>1^V57F=S`FsJ`9`glE=;kentdP-;lW6B|9S$!15x^u^ZXtFh?+TTGnWak3Da3=JQ$n6)iQ@2>D1Lb~Z0N%tOZ<rqiFz_^6|4U2A0%vCJSrd5^5pp^Ob8HztS}TC&s#9&gw%`YblxH9Ifj!QS|AdE*05ToB7sH!@PM0*7I-(O>=$sd`iaan=*O^_;4RVU&lJ0A=&*CT`q)D9s*u0fjI4&nFD8=<t`aY!zTP)01o;ek~Qq3QRkU~)17^#$CHaVW%@b(Vn1pEwm93#i)2+1-Fo_p)<kdRsH3ef%4cx=5GBt_9U01V$S0BsU$p6)9kq)bh0Yv5-bpWe8LpdUC^DDBc1YDr~u)ij$rCS|Q^B;Ra}J}&1zds1m&KfECzgEeH2Z8~)BUVGuwAmN#Z%~?$<&rELaA0|OzuMNAbb{Lghpq@l1i;ybsnvG}4=_bu~Zlx}2Ufu2d-3|OpAAhHkA`5PIH9KI!OJ%UoC^w<sHj9<5h1cZj4G|D-rkpzl6rEiO?c*kg`v!6!)C%nwOWK~Pq^C(*3@`n@eQ$dr9cs(V&u~)R$rX5cHa~6l0<t8THIBmz(374EGKL_mVVh>lp|cnZk{T)wQu7K#KHOFEO+?si%}+*0A#xb`X>Sn3m|r!6d@icl*oW0FT&b6bs6%2$&j>A1i>oJg3mZBWTz&bdGXUO=OJ^Dijm?4_YC^k;f*AR(*}T_qTA{W?Jwl>bo+6TTi>o2tOp6HAnQM14S+0GjL?Wz2?ZoDg%v_vnG9#)L`i(!|(_V5XdlR(A>8KKWaeX{GLAK{g-YaWWsS2Fy6Q_jYh5@X4Na;&v{G^FNphbG^YZpWsg>8>RWlG;Xylaiy1AP#9(9+O8@g;cWn<UPMOb_FRfj?XL+5{x3KM3E#$vtZMT#%W`9vVl0olj4RhN=R-lhy4NjuvkssTvz05!Hc*X1najyxi-NQq>MO_r=O?c690r6p3%xm=!ybj4ljf($}~{ulf;?Bc1TPSw>#Og2`Q<n-GRGwkoo7O;;QJRtHCq2tV#)^~(A-g<ONefw2!nFbKO$E-GR=S_?eR5f?pc31B!a9k%s50bYu@rA9PbGFSMw3zg_y3v6>>V-lZF?1>oyd&&8l^Fd<Hp6zpx3_)(KC)Z+vCoP~;-W-TIIV9=&BV-gKk1}XRxqes>*hoZszd*s3r{Ygui{iY2EG+D33DAT|4B9LTr{%3NfgBWKQuZT@0;9@<K#GoFJnqq4l<jKnT~tLZUhl8yImY7oZ9tCfWsX&zXPjxMfbljL7q6Ic4k`m<-TLByXdYA$ccV3;RRL{f&JAR6qcjm{I4Lggs7E?sS&wQgmHD&%=d!`k<6&L~;8NvdYZz%TtS9i<fd)wgGg}TZ$TVT~t=0hbE-$Gc=x<`tLC-?5$EEa|czUm<kiLj1H5u4f)WuJgP{dv{iHHdzyk@p~31YfGsInb>M`Al<9FFYmCw4Vg3fMFPu=H>H8Gq7#Ot2j*Ok^kZ)+3(_x>j7Vlv2mi;n7{&Jik#Ftx)`jOIK`1OeDb3+|w03x%LE~)=Ev5ZdU4tOTV<Gp}~7jlS+dWYP>o?=RNj%&ZpqfoA#&9dP0m)ft7_v7KJZfN=4}6uybj(5A{2lB0)>6*JCLQdDk&ytC9%AdGmYy@I7mHF|kyd$a;s<AdqGAI~q-;opr7k(XyfyH$?}^_b<m5RI!UQ`4Qqay7;$-F1C)yuv-f9h0CH7P4;ASLcuATy8I0fYu`*1-?QJ*x_U3k<sQVybh3n$T|ZJHc6sGA<hrL&eVy8M%tprwKU^uCe!K|a?bd$@0jG{;Is#(D^Vd=$U2B(6JLL|gy??BTMHQE|={>iBy_`1~ep+uSm{_YS_)hikriMpyOlF5tZ5ju3ArJeO=4#Q*h;#40kQA7=_@u=%i@jlVerpHx>=%b0xGMptF>E{lYR#H>&daAa_it8jE)<xOaL*!4p0Y%jORX)U+raB7BbBZ#6#{FWkGu>*>%j76@=566Qhod8;#8tY_;0|VBxA9lyckCpa$E5uzOc;Hi3I8gE%J0j(m*zA9sGBR5i9U~Z)Pq^b6p+Bflb^5^kv_+cW<6ratU%-d!6d2U#1w@q&HrHq)~+B7O<Ng3;*62cBXam=Msk<2II9g&1WBiK-J;~r0cC%ZpDP4eOB^{OCU#yO_F6UUeVK)URfb?B7VQzHb1(<V;6z-x^mVp6sHE>qDc4Q>JIIZU6<+BG}k3>R`&Xr&^|zOl8q=l=zx%fEA1sA$3QXHxat3cKF(yfvdezlBpan9WLK<3HWVpZf%c8UayE}GYy5;IPP8M4f0g!@e4DXhg;WhMf*~4?4?<1tez)GPrb+MXkrgaymp}f-V2jQ4zPa9hbkSBl{&`*FSpW@Gp&m^k1A!2OCPRDwb0z2OWN#GWvPb6*x1EKl+!516C-ji#2O=dtwaXSIUL)GO9c)q<Au0vBxy5}@0k^V8H=l0&G@VS)BNA)~n&zscIMfDeXBr>xsVc&J+o{~8V(sZEg7N;)y3Osyyq|jI$&c)N`Lx%y%oJyRzc_lYNcE+N-VMn6{&x5Yp}1>BZR-d<K^7VGA4Z^Yn~@^3hvhwVY%fU$;qF~kAZ=UQx!awQaBd$6c3+%SwRAGItz~q&ue+2^8h7|%(cnI`X;)vDvb*I2lrp*H#fe9czm9KwrIfFHdoE-ckDGul<6A8%zOyh-Y~Ii96h*zTa2Hm^LJKbTNl35hE55kz1wVhIcNf_gsfyC{a}XmCR-)SDcrpv@-2MU<cYAte*K{rAykGVbuw`W4UOChho|K-Q>58&V&(tVme0z1$3|4imh=Ilnhm0Q<Pl$*|dzm-c7p4OO2b4H27hy$(ebJAZ+maBOsqCA-&XNkjYv0?EN2gGbvTd2~q4qSkd$5rqrGRhSP^SkWkS(FNu5JoFs7y}8Vf^O<Lbo}?6;iOVT@%gxu6-F<%RFQPwP4<ws$o!y?kKE!J0E*3kz$Cq3ri9Q{&|v5RyK6I@PH60Gr2goi)zJ6eal5Sm00X+X1HCLGbi0wt4#_eTbYGJZWq&GsFv>9=C##AOIq#^dw3@oho(|Dw7WK;U?|#}xcd`{mpqh_D@<o+HeH{(w%jzOI}*PR5p*2arPw081l2D+g0r=(zQkh%mg9s6T|-q^^TqH+<$4RB3h96T%k#jo5Wa5toTgE-dlNiz=zt^D4%h<?wF#o4)@EgT<s!yqn!BxpS@p<1wNBrTO@9%V-oEItQu6`IZqLfaKgks`@pb@=ouch658ume>$}mP0RZo64*sML{R<zp)8O(gRxlC1<x0ZyH{Ij`;zHXWs~j=Q)}~8Sv#W}AX+eHq_GESGg|f=oN;J^jn4&CgJO?qgN=OI%U!*JwELC^nyO26GvN^~RI0vD=v@VZC)ERte76NZvN<ct4&BC`olq;)vQ$|z5JC9b^hzwafZ1bC9hZRwKQ0A$ndZS46BH4N^wSs-TT6G_q_A>aYq3_WdAPVZbD3;dS>~nU%btb`qZ@W?iwMWpKW$=M1lVt4;2A6}n)`7^kx_-!^loE?=Y3-&e2tRjXTS{&>-rB+?55XIoERKn$LYbzbfVGK8cdZgF(HTTq6;bqK5#f%M$yY{~4yhtIZWu9u$%E8{U5Ek}W#0-dXr%ARTnxy7NusTza3cpHp2_;c`Jre_0YCGZQSU@vj(Rv8ofRo4crPgOXW0XC0Y<MEi5ecvJ}6cS5pZLn@99DK0Yw|BTEwU#fYj1&06GrEVu$)5Wav~gE4n*SXMo8mA>>9Nc@sR8k_K)Ho<K$eIZ?<s=x53>!t&NH@xWsSaz`-UK1^_wHn0+6{ZPoGs{v2Q<q#`?t#vI29Uwc<kR-NG(4Qc)h20)dc1C<67hM<ezpf^SmAKG=@3Vw}Qt6^jz$Z+90~jNT1}C^eq@q!h$2;mv1|bn98jE!e^FP%t3|;6K3sl1TFcM*YM5VB|Jd#eDQ`3#ZkClP+fy7&SeE_k8o`~7WiZWuzit<2meTrR!(gnzTK}m5LrHFH-rVY#-y6sp?zv$&aSV6x^O&pk+%!uXSJ;LiC8w*5MUKT?g_8bUIC|w#Dua}~O-Atecv3QfG1+-2KcrDO6Oq;xY5lm1fl_)aIJISTJkx3tq^fF>tE6LN9CGi6CwiE`VmXHb91~p>aXc8%}8c5_4Vi!0O$*~cc#i5k055n>2Ev+b^0SAcdOZr&#ED<d$2^^8aRBZ<!crhswc2d?E8bhhMQzA)47j7<cUvzGWSh|va22cZ$5oMZu0$9~&WS>ezGf2eLMrX_=HcYuqOi?C1C)Q%Rq8gVptq5DFqG2#lfldv&u@hpb;^#obY#C%86#y!3Lv<ANAb1CR)QG}nO9>|=xCvhemJAk^`Hk3fk?~?y)C!jLt~F$O+yj>`Sp>4tmXq#5zC;*~Vl_U+>7?*b0{mlDuGhLF(ZW!m#^YVJZI*!Z!lpHOmD%R%<I=)PUD1)|g{(x)xtr|h7{%GLNtUV3)V7`fl)%>mY|XF<_HA0;+&P(Xm6FE1?5DOvy1-j6(vRhoWp}2_#mE|{SQX>+G4t#;X@v#}c_JhSdw+^CxhF>fzHUPn9#;P6E8Dfx30gzwPbKS6P1CJKfvkel4%_|G{wS79fX%9b$?o57R36!rGm+h|vMa)ixU>wfwKeSO5a5%ehP0sEfBBKs${I{rU0WgU|5*mo0=Z*sBBJu2=Jvg4S#$XPy|cMRb_L(IE@5UrgW}a^kL4PIEz{H;NyVZQ30A>S?-^;CP4BCL$$E%U6G)_es(djm^fx?7`YaL?!_?#t+{eHoideab6|_A@lakufQ0TMl*r(1Zc)dOg3!&y#5Z|#+RY}Jx5#lqm+qb`q)INKrG~YG-S@R0DxKQUmu;s=|cT*jcCYD<lwN0dzhsiUQa2PX`<inJCr-Gs*8t}s011f-E-&%`=2{klBJgvpo2K0m48y;DgWlpi^0sNxfRfp9H)DO4~_~c5;kC;^$^(zS8S=5M`kcKHGNCOKLiyDwD#uHFq#xe7#crg3g$4(JvCX7FHX1K>bN(NjS*m*dCsRkoUTQX*u!g76UT^Nx7wDy2RSm=1qdUXKexed)MD(!<XlLeG%KysQAy)397!itc=q6&O&m5ezz&(ukY8-fckF2$-yX9~4N3>8?FzO87d=!|1D#}Vda-e>xbwKT&m$)hP{R569H9CuB)1Q~XgX(+b}S^zGWikTDP@2X6m&o#?r7my6GbQS=8uBb;6>pI7f#lf0kRf0gO1G++s{>q?cB4vim5y3&;X;+_I3H5dSOrMw5W2HeigwK*NM_;U$9cj_6`GiEDab_k23hI298583HX%mj&{y774XIFtS?uBAK3=D8SMX7Szm`@ZbFnwXGCn^AIF~@Ks{-)n2`c$-_q)?wv7{Ul;&=FYc1-g`40o|S6)>COEOK)2wzI>KzQInM_xh!IdXad;4LSPxgfN875n3qDS7rArfdH|U5bw2wH*d)W?fh%>T-X9qoAKdi%#K>Vi68s5CVOm)BGARa?iAowVmXIamSBNd4Y)3!LHETmC%bbJp74^j|AYCBN&kC)8bg61OSXlU0F54xN&L-?61M2jEm}50ZG9j{9dSR4|Vwho8p_kCZprS4Yh68Al`9!^lPjrr1;z(A<!k&mD*VH<AKKOvV6<DaHr6NPChXF=09-q|L%L37Yjk&lM6)i@N6$~OBP6}J)sbocCDJ-EHf-zv9s91|7jdqmNIVPowQ%Z$|^)W1B6;jhH`K0VGX2hY_%80{(ApK6S643~-v5xA?c}pBa>?gGfX2vnSLL5m9SN3W+;OVRgB0;={8OaKe=|Rzvx|&6GbrKZNdsm?mN}zo5<|yGx8JyUE)I)R=bwp5XaJtGcg;flzN<_s{e(W<pQ`g5J07yz3CL)Zod;)$FD@I2Q&axU9a6AFzhx5{^B?kbfBM2sVgsiwgDSE6Z>d&d*ZfPNw{EWeZAP>jD#nws8rl&><P!^wP^neu}sJ<AmoC?-c@pH0TuoqKuAWepqK1)mwj*to>MU<$vfSlzR^+rB1)A@v0LO83gbQKxoupDOvV_MKM8N!q_DA-W)i90~_xi7*xWIP55<kl=XT^Z7eO5{sbX)y@<;({PDh*$$)4al4!FOD%1sY}AiV9rC-Tu%U92f^e3;0`#CxEVSsL**|S!=Mi6VYKHG-;}r)#{*E|3<x6eZq`_1sp`g9(m;Qee6B!7@*GMq3lw>P0hXE=(K28&e9C}RO)1CFX^PZJ6)2ouBmN-jA$0{lm<xLX++oVn!i-Ytb0y!Wkf2|RF~?_)5;UaF6c2Y*RV)d!HGea^apVfAZa%F#gTcf(OBsb^$&h)b&&2RFcBOg3h$t!d1ei#*C<Z9*HN+MxW)muhn672p_a)|`66IV>!`vnF7UN%^vf=UkVi6RZC?=KQ04c%$a(ybkrT?rr5=<N9#ZVA-dJ;^{RX*Kk9VW#Je-_gcEi2`pS(fOcaHQjpgW6!?0DLc8EOjA#;=UymnbQeG>o|}LxQ0%IdP9z<_7qkvR#lb86KU)Ux?1QH2^}g`5QXKFUM+`{DY#FOHds460M5WlO(8Lb?l?PZe3YKpX1IM2oNLi0Qh3Qaz|&zxAXq^EDGKT3@r!uc7#ZM55u4*2J-)?iLW|_nF^%vq@zJR9>WOX=M+qEhDRw`GsqCemrmmj&-?(GuC+XU=@={^M8myPb%TxFXLtRz8iiPnSRi`Gqo&`MSY$D%OI)svP(LDfIMS}$o34W1M1!m%l2F7lm_$UB>sX>LZhS|5Pp3i5J>2D@eCK9<dIBWV;nT-?>D3Yf(L#4zKR1;7<$n_EdC9iUTYs2R{ML8wYRLXNH^osFjaq%*yd%`8qHDj4@h%}rcO+^}-Ol&N<I3C<F)=nxeaPW^*VXA@>zZH{7bKJlv!z2p9%`j=pNt9zUkZvAprd((~i3sp`f%U=yPGPeu_i|iFRskqln09DMWY_?{<#@b!6zQem%G=NjA84Xf9HXNnahmwMBvGZu9jiDHhEUv3Oekp~;r+6D3bmF*D;_SnkWvM=fQx0M@d8$yZqOG;KjJ_L#ez)cFV=ZFBA--O^NE<%K#6?XHJ=P%@5JHE(?p-Wm^1T8WF1h=%JIyegd8Z~;&0qJgf-|(eML3<VgqA|;uE_r6Um`iu`u7njm7t6dSX#Zwoq{AED_1i+Vme1%vpTUNT1N)hz2jsM0f+*iV@6$gik!sVnd7u-<bgk<h3Z!@9heCuTwI|4fHojLzqYng{4)PPn>7mZQ#*ZqJ&Ra$}#we6u_*5soYCNq|Hsx!f3;N=<6=%WRx<<<kZqnRxJ~8KC-&xq#|Z#>>M0y6WYamXp2@}Ec6+K_?f(D<`v!tHY2Z=Cn|EIRofJMvHu0{8VnRnGNwDN3In;+XwQ%(jX4quAN5Q6EDJW4A%=0LPwY&B#3~RL)jxqEoF-=5F0&MW<Dp|huhyVg;Zfm>BFMlQO_+iC#N^@A^f++RY00E!!ujN|;!>>DW3W<r;lcp((x7nxts|NyUJ0Kp@rWvjrX!CrxWLG>-1CWB$7e4UsF<gus%1dwM4MLnOwq(*P-L3t7>|6GqJH89h_uSsJu=||1bJVHIA%=%408@^0NZ`7B?e<lzO2BifT?q#RPh^_ECqKjEaG7$Ed*txozl~VGZKt-R*C?H2BAzNWdtz(a#`7gM5vMnYmfVaIjO3DA@l{CPYP9|rtrZ_%&#L!zhc0;1hb76?U-l7@`d?{8O(*_XGnQ~q5!5|W^k+xen1+`xJJ3=WtR7WsSgnNz=7h)%VYzAuTK#Ded`Uf_XxkpBWBuW0!6fd1r(H6X)2%SCIH<-B$v+tVxP?FEO*T6EM0uAg<--9#E%rOi3-v!CqlT`L~?jgSZI9m-9lg+*#$Tx%Ia$za-kT&E5Sc->gaYjbyW4W?R@l1NPfhhLiqp}f@B8<wZz-#U3@ACinUB>YF9-F#L&e1k8wg!hy?^*V-^WQ^So%f0)G*6gSwi~5dE{%-z(N+S;%dDVgU8ESQRQQ)ugPzB&H2f9A4N;7ElV+4?~}8$fbSFqa4VU;Qe6x>Nyp9D11^*A6b=5Dg&MX5~B}(ACarYN?PL);&Ed=F(a|g=t<B{WR!8(F$S*=;Q;J$TntQMg|Jv$2)FTB8r>EmUADUN3I8E7JUGMn-YS5?qoh)qmspAkOsp-0%SsX#2nFI9@G>%SW+A?e7YX8!rB456wPl!a@hb&4xn`>4F*}GQs%520F!~~rvNkrEDKLV-Kk(l0)d{!qd#cM;MS?yFu)$a~P#7W+GY)eu6O+Qigaa7DxR8{htk(*A<_ZDy6yq&q5de1K7==tw`z4IK)&q!e(3mKsY=D3WW{xDh1-4&{riT{U)<lg7A`?Vp8s(GD20uS{u~sNme%M+?!_e6D#iPr>fVu|kooJ^p@BrcU<iV~W7r~!JdzMnhl**P^q*CPV=!=Y8%Kd=?XW|7J$foE0uEh<<FoP+dzz%5~zLiV$Bv+6ZOT8oHkcXil=vZ264lkJaERh55iC^l~2OP>t_hhHE>z&IlL5UG3Dydp2ctqppQDU~=>ud`iA}lm(VQ{m16SC|okfN>KV<xr0;*Ft?g8+o0joYV|B?fydyPO{c-Yy6^lA1KtJTa=M{blR%w2pD~leKwIM6rBvF*R#B8c8A2Ar*?iJ)EHFZKAY1zrHmXP#`tvW%h6?K{q3`?wZDOq{g?Uz`*o#{pf=WH*4{;IORbujdi?hZD-p@LzH197uHZoPE*We=PVYLt~G0<{dBR~q2Xq^=$;=U<uKDlr4!o47pCzBJc0;D&l<jOOjujt3T>C0gX-c)rEZxbmW70K>1>(3!iUfL*D|mE+n-CzpAkE;-}%fp#404AM{UAUZ`g#yp4jIn5J;^MER97{V9j5*o(&5d_Sh-*8rVbn`m!4}P-Zv<iQmC}x$#@J!|pc^*^%=RGtnB2ye07J9jy!Ac;<2$Mu?O>5dC%;5z`StV=)vUS#Z|HJ2N|O^Zb`XLhOuBmYlosOmdo78-jet+2bmElr9Hpz(*6}>qM)tR}wRos8rOkR3vIF+-azjq_XP4)s*^$J=f>mqu>cEe-AI)W;RrBEwZCtc1;-&Kq0!`Z{NO1R2LIkGGGgmq)y%1wGQ>Tt?CQc0_o6EsOdtC=|U0i$IqS!&l@|Y9G+EJzU7~eh!9APBN&FQ;*CmRSsZiw^=FmQR^sO!qsc}cleSYXDu0#^L0>#@nQ6!fVBHbGTANSVUfzXr>Th?1$8+WazvZ4KBcAWGZ_qB0)X_6Ul}4ywW0}=8e|Me9jwHd@+SsismMIR}?ECl4&NHU=RDTG-BcW$wM<V553c%Hn?24hk?d?IgOxLMRrZgUa3I*6I13KApgG6Zh-h6fkHc6BL!uzYiPf`l^!{&>WB*_>?+B(odYv^>7rRv&#6I1lsVa{l0cz7sHNiWLmIvzY_e(Fj)cA*d7v+}b&j#!T_NAvdQtEt(<fb<hzNNP(v`4n+h1O)F~o|7uKsIhZ2eeX1!)>v)|i3c6iw^4FKWRyImkUH#nKm+o+{G2`QLNQmqZ*~bc&%)R*ZypLIjE-7D%&2~G5ao?_2LJagTx%)@FyS;^_ViCx8lqt=HpH^3c1Zk?9fINHtRDTvt<<JT@h@9f1i6#KIRo<Xkgi|Z331z*kiqYcIwY|cYmo~6emyL}9q?rh;ri<VXAB1^^%#ttHIi6T=Xb}w&Aw$1Rdt|YKce_|$KBikWuWgoYQnRZ9@*pFZZ$?Q(!TEDC1l5HChsT}Z+QO2ggXNpJXimCAbBlBZR)?fGnq;M`YXxOZr5J_51TM}p@EiziH6aaZ&?1EomsEfxcHAu>d3Nv(puzp_=+R=dvWAPxrij4PT1nA0Wd2^ZzM@hKr!<3v&&wJ=^u6)Ev@0R#&G6%>(~k+><yR7Z*{er?~e`DOeUiogz+R;j$<Hv-~PC!9BtOl8@rD7KZoxS83r*n_R#D%N418JNX7aL-BDQ%NBk6@`#_Tv)8DfES8MfsmHka=I+c9op&ED<`37hm(UkRU*Z>wh$TS}6J;y5c;TWcMQ?e$qF3f%|(a`d6i6I-Li`hOupH#JiW#SDlfl9#;g*MNVn`1r7(LsEu%iJy1SccYPSuE(}^@NkjA2;8guY>BjN&#}@-p;don?n056CNs$E_aU&J@(kx!Dt^|H1L~*dsXmIW(LT#wN<KYM3n|=U73ogi<;@2;BcNDd6TcLm*|-jDAe8BE9$4FLTL6wJGOi!=whNznpOPkt&_X$uJCFYQJ2XDZ7Y0b#4>9ghV&`a`M|2=q^jYrHN)5<nr*e=Y^zqxJI+emTGQxY#>&o?5m3}RK?afPX~zSS!e$9taaoyB#C?EeEi_}5`3H%lHroeU->B4;%I{@`__RZrMTKOt%F0-VhZdfrrb*FJErMo+qBY;$d8vbH1xsG*v#P?ML}{0*0=A(%74?KKU}`%@_m|*KlGy&;2fHN2_f_RW!={4UT3MXtLPU8>uT3wq(1Pl>*{bBi2j1i}XW*5v(xJTC;S(ZO8mlo-p}1<FloDAMn@3lssy9wct13dZcA(|l8$Z<2neAR^TTzJRPcrfrMlf(Sl9ox>MnSK#aID0fTpt<fLABRMtg&*1x}nzSC!OTksfUTh;cta2*g^@RcS1a-uWDCl2b`HA67-R+r>c6_N|SKE3m}4PY0|Ud+6^{pya2DO)~`z!=fkA1qrR4pq2{71d_idoC6SB7{#HR1$rSxs7%_Ov+Vwef$h_XFG~tEGF27{|WMwe6Z|2d>cYRmTCzaTgE}bjqs@#C3sF&R}8CluzTF>s95Xh_b=Qm#S5eZI@Bsh|S--2Lq+dyiB2zjAdLRf210Q~{%*j0{;&=Lu<6yr<z2ZD1FRwSZY66qvPOxBO+ILs2cve85hVIU^*0j`EPBai@ML_#7d7u*X!e1N&*r~7svl2X5SNZ#{*+<}l*++90<WX{*1`x5x0a$#(WlAY`Vifffut4rOLK8@Ow(y>~7nZ?DNBzP2)Ojl4>-&a|S?qsY59W3`hz`W!~0`BC(KI=XCG(E67arXTDjm~>7vfqBr_VV3!O;K#$+5OzOX|1Y&@~$F+Cre8FftGt_jZI}&)NkJuSu{59H@N+4S4?c%_E$|kjn{3b0|?fUWe@4Yv%4*kShfWQB!U6IqaN0MB_Ezz7k!v#Cb?%z8q-{+;;`~zSq423UEM=KE+_W4tvpd`JMwKcmehkE3IpB5nQuJ%!0Xt+dnkQLS6M0>JRJp4`kk<KsJg3?%hE>+<2(0_?8zb5_QT>JI+W|{N+Ag=-Aah%4{Q2(c)-%8(CjyFEVZ#+AMk7KFXDWfRUe*)E00_lRUX^fw=Y|F|BcU5E!Zmn5Tdr-+>@CpP6^QU27djO^N>nbwr6`wUkOT8XBMGl`9*XVZol%Rh)E~DXZY~)gN4UChs{1TZgk6pZgbzfGokQId;qbvaNkd^Qq=K7IJpRWM9kdtTiERGn_BB&@&?v*aoDf3NB^?F^CvXbnR|X}mQ{Yc^t*u7fAM4U?0u`0wPuaMO8rVTDKoM8I$D#v{jmQUF+y=m_PXKZk9^@MH~?VoI&l)(-BvR6nQuQm<K`|fZZhM?w?-Rz&d4<gO$W=o6pX$7do8=ujlId-_2&u?ht=Zu&w7Hq)!L0?j3c{F1=O&fIxG7XjrPY7cgnp1h@A%&65oDcdTvNIw@paLc6@OHA;PZRycgPb%x<KQ%rIcPj_NV{`PYC+x6ZfUF>*Ak?gM`$;){--g&QCJYqtq1m&!NjHn&a49RcUqev`@Mw0uG|$R%5IYx?}p%|1W^j4Bg+B(X?B$>YBdQmaAIG?&F)Zg+P!*6K-S)$>;IJk?=BW^s-1?GMJ=LpT(tqUUXjhmg_L)BlD6<55HnML2*So_;r!ZQMawapzN}<{SJ1U!xI;4ci`;0{dy&Me1|#_Q5zJ+M}*;BC)VSr4TN}uE}MJf|@WonR$|Df(8pb4|ays25=423?TpwVvUF&349)=s3udOrpz6K>PK5=7*vXnWsi5FiBbxmu(7CfL2K357REYxqP6g}#H;lH<fiT2&35Ydwy7k=iTB5$LH6unJ$kChzFx{BBi0uqJ*P+NUEF-rbjKP*T3em;ksy+hO_7tbclr3;BLJBsS8NORqZ}@-eKC}tNxwSQ7gm2GHcHi~m!O%*x|teoK>P#s>4r@@kFsQ4KOVUin`%lk$DU_yxu!y}vH%=!f4T{+gP*_DD!#0obqG7FD0^^6bYYsQ+)-DL`;IpXn#P2!*syEu$cg)sWe-0$_)*Ndo9#n$ZLwH>Z-2;cJ7ICHNe3w$07RVvdB9^42X;8_!s2HKP+oj|neyQP)Tn>%n!glWPw{qSsr_J~;QM6v0O?iht->}Q#IV^_dw;Y}h-R~#G`&`4b$~Oaj(9lL2~M~7c0?7cB>+K{C@C|OqpFT#G?PnURxJs<kv;Vj*cBWj_{-Q@tAHWhH#g5%;f@v7$I-Te`|7x>@&^PSo0rVKbD($@i`TR|j<Wurn}bI$X^>9i7jIxV7*oV9ctDiw+dnP0-&()aR1>f7w;SjG#IpUFAqJIJD!WEphD2^Rt>p`;5c^rKio9o6kzeiA&bkW3=90L(-}8b0-s;4a4i6jx>#|7qN8J8-t0l73Dp9rNdS(wU7Cva4jfYQEpccl#m5-~h$=Ded*|%p4tq%mSC>nb<kN462tFbSci#%-{bpMUsv%S;Nirj|7;Z&gzq1`x+)CUWOWc%W1y>CB0TBz8GPHrLgeY4d-DJG<auWrtEg;l)$!oo)8zGIc(nEFhqAWDcY18@-Hl78D(G7THF*Eko?OJ+ko;1IO-Bo97D^9uEzq+I^$H_7C7<K)$G*~4%6;iATkoe<D}{Qn7ilf*WXtXp%eSOrE=gBMf+aJ27@z(y2;4VVO|CT8AJ2$BGkAS6+vn$`|#3pK83&HkO#O6oiJngix!)O&ya$&{Np0C#h9v)i0|j?A^jj3rrIRnc$48_3+hTK|x5Ol?cqd);@>JNkW%Ux1rqb5l|Yoqjap77<}-ZJLLbq_H~tvyOw)DiL3q<z=($^nRUr1_T%eKr*m>BhzLQu%|0v2_U6Pnk3N`YCw0@Spu4xMob=`Ks_5Xu`0`M)XJ3q^=-X9I8T2(uXh8<)&>MJ8XW1|Y4Q)F+c+VxTxh3it^>f?qOm_&Rre`7)=)tEVcfnC^M@FyY5}OcO>IH1&-;+-0+&C^W#eZkamvQg?SCk3{e3+T2ISc#f6NjFb}UudN!Ivw96&Z>!bq0=+%>OrOfnzNJ-rFK6h$|B4NnhM4%qxjT<lRlnxLnU%7wYkR!N#W?n~F)S#<YKoMcv8o<`?Uis+XT*8u{oYe(aGx=q*dY6}b_8$}OGV&(@BGagH?C?s|Ola1r=5M|-Phx->TSpszps1hqv6~qDf!oLGr0dS)$tRN76URX+qRr;~}yiKO<y78m{wG`v{LU_UM?;Cq^FEI(7-5J~TKWrVfT?^c;BLE#)-}q~`_gf8^#l1jwWP@l{Pj5c$_0;xsRPRK3)Q``5Sd!|JxCam!2<I!6xDoP*#$?Abv$OYw?IDlPQWQ@a-SXn%?Y_lQ*d0gT_ve!5be!@$oYA*qTw42HUWe<lv2S9m54vgd9R3a6D343$PaYprv#h&G70vBG*W``l%u3oPi-zvc?dm@=dV=rxP6b>2=rNvY>#p~Aizg7TE{5@2ea7dWo6nhuQzu@@&Q<&$<nL4jmqz1$ej`d2rD#$s$;1bLmicONtY|ot@PEOV-SK3HL8WxexRm$jVN<g}E7>Z;#jY6uTVBOK%Iw7I(&~=21dfs1XS>(z|6AjME11Uf@#6Z}vh*Mzv*-pdzDNe4x%dhADlk8}L=kJkC(Pam;tP(jcssdBfj_jgzmYWEYl$n@pLLS>yydOuGYJWl=B(|ySUL;Eg(Uc%#+Oz8T)$Zeh5U@3@Ws02Pq<zQ05Wy^X?%h%O>SQEi%0^r<9Toac;uOCHr7h)!Z}2z?0WJ-^4Jc!#AW)Hu3s(ScwNz?yd;HGu<w96%zAM%PnApAkR>GDRujHb?`3d<-D$=V-uMBbsmkolDfhcmSeeG-ZZvY2Bz(WUTAQd}X*`kH<@w|lRah&8*9K+unqLv}TQ@40&3iXmu_}6u|6YFEE_X{E(oiNzSoa2g+E>5#fypp11)JS@Kn>+jynb3t!+6i-wEO!PJ=NxuNDY2XNGLvc>;G+jBaqo@G;W;r_tI%<)99{57%^=+De`(5@!X`ecjvkKAqZ+CAK5hvF0-4P0%`W5XFXqL>j)V@(OW<6tnOvOy}oX|uz0neD+6A;;uN3kTmkFc0+nGBgPP5VWEm6mzEAlqDlkUz1YdkTwr3rPhj|~z(JHoJ2rzQ*-&pm9vB>RCds_PPL~X(tASoVb8Qt09<uL$Oh%#4$XcXZzlJ>ONI7jhV+{iVlM=A;*S@bh{*>6_Mjk2XI(^V0_5TDMa05cxOyUM5K)A}WC?%$NH_dD?^n>+1GwcP`ndlbJzpV2wlIs5m@XBJg74xeX}`EnjDi#}lZk3tSd=aq%hc=fLsm?@9D@9!U98K>muif%MdKLZdTTeTmWo+=8ujS~uH0x5Tp8~tQlHoAlaX)HM^&WNt?%fXSomCyC-ZOju<|6d0t{wbJjv{HRpUX+c1cnKsrelB0IA&RXf9F%XOK;%{D%TiRT?bv7hvRqxzqa9T&ikV_GQ6DJ4#;vHPVH}Or7mVxqx8>V-9Wb8g*?lFDw9oM1to6(2k>L1gxoG?lkvl7&uFqNW3*Qvt65h4+!TkR-wpB`(`@pTV?SQf$`@?&-+u1xXpCL<>Y`0-THg$TTZ2MDqX-0H-#I_8qe`@;9wgl0zUva;ZY~MWpwp|^4+Y0+fdEH=WKZw&7^67owXP<(t;#4s};>(`5-?c7?pDrH)ER2QIzu@k2x%yjZKSWUNu7A84>zwqVMw1+@g%8bnwf*Yn<9#5$F_oD;aKqjTTiZCV4w@QjkcmkQg+J$nwpw#{{8d^KbzNT`#{)!#L8h$Su3r;^x#O`I{Y&x>BS{+3`!%hjG-u@j73knk!JkpKSz5P!!9;ARbtu3=fdE9SY80Jv`SnbEO9qA5H9nR<mz((70KFAu^vy>K6Y;ssuuHpE{=AeW4^E|nQTy70`YT<=&dwLydl-HA<S#LjfwIn`HiFvrN{vLV5ncAl{pRlFod_aE(RF{|R%Ou19@t+yRTs&qw?B(u<ND#v#_QC!yK`XbvsFDxn}LNW<FDD?5{A<DZakrN^YqvhwkVA%22t~w#m}}&%awJa+XgOtm%dqzS9Wg})ClJ>3_NL^k`wmFo~kYyeRpMX@K?hmI9`fMIM1THx&Xnmy0yR<$XOG~t-EF`2ewe(&`HyMJ9C}<$$jHZ78hhUnhgKO)>TxFF9tu+s_#QwI-M%I%zwk-{7{m@BKJLvzu-E3B$2_sTnrM!^G6qUZ3sM@1egq#<*B=rU&eLEGOjnNPA|9?^%>umc)Q|u>J-uM&3}~Gy;y%dKK#c))U}wN&R&I=L{8a@o&?V-)!Yby1%5O&hK7CrgCc98`*%wi<0N}vJsOS$!=@N|D?p0C8Klv}B1~)XLdqpgHo0zh_}xjmd137oZ9&wvT0Vzt>!?58x3hFG3=6Fy82D?aMvA_Y-RCe}#~5*wKd!s=2iNUhVXMKg%Hkfr6C+hVGjBa*wf%i3ThZp5_O&n&!6<PxLBBc$bBzQf@$tR=&-QiHyIc5$uD7qu^u1L<k!U+C1267%Z4XMvM@Kvu25B9HMa<6ow9MS(YhW&hMgXus>&J3a@U%bRiWUA{7V)sqa@&9Pmu|PyK9%Xe5F#iqi3W;KnQGQiKR)LI=E!-2!dqygFyZZ-<Z@l?CUjSIt4Y*37cbm08lnPgHIL3<&5x}=3Nt%d+-;nolvbrt+X8j&jtQJZjm39m;tJn4Y%CAl6YH23_U=3~V;1i=+Zo(!8rE9xtu$;;jpbuVb#xK`(vrms=Y@z^IgFcu3N!*Wlv<5C@d@mCtHxjql`f0#?Ee11d=bkcs06EQH+o-w7&T|d5bFDOm2e~~@r$1C#B2(?OR7!F#-KhBEdVy4hi~9na-T&KU+VKlS3%CBXM}2X`(dgV_O^AkH4MtYYT@GUHS6gI;2~-JOoe*ub{ePsy;NC%aAz+P@EP>7M)yyP_j&5LH;$eU2?JSn)M|EA_e-HGu@$sHGD&tr4AisCYIOE5i$AD*J#Jo=KcpgB_2a8z!AMsTR>Z=C9Z@Aw4W3A<S(s)_%v7rAN&LxY<J@Vu7Mh;%IqQ5ao4?2@92>;#knND}C7PPVPvCI9erRyLF^=R@h7x6h=cyl``N%?4S(;QTH>mE!gSp)h%jdNtbv=k4)e(|}D*Z~M;W|1n>lBn2<$CBw_o+gmii9dd$iyhmCcPeCx~Tq+bn~xl6SC`7JnxULTw`=3+JdP0>lX}R_PHu*`%7Qhu;Y4zL3BH2$58-6ur<p^ar;wwOvvcfrF0}F9e=!3`N)fTIA*cq)<{K5wR7=VPo;_wdPO`xj^vUEvDW+vXlasoGMI~J@zi)abfhd05C6BNdE?Xdg2&LsJ8Se&8wBE@$_I_sM?wOR(vldr<Eu62<Cy*McS;MM9?NG*Pn_`X0`ALSpZC-FmVyA8Syq&FwaaJ?Ix-IR<?07>IzoXARe2pvyCa&PDi9%Gx3^jn^a99g5GT(dzV0TCKC6GfYV@v@I1`sg{N~bb#ssu<RX4ubHL$dw&5StaOgEki6b~^>V2P+e744^}rhrI;*TRQ|GEI~E_38UGZ`+hU8~wTv5yZud)X~#E(OTaerJ}G3RfHwR@#EYUSpF;rc|6ElSw#(7(5T!g9EZJvQtzTa82!&qH?=-OKg7bKVLO((_?w(Vp;GMVmX6aGyC<pV##8J#{e@WzJHs$I2;N%eE6W;mhT~4$T>ib*L<u=<Anc=V5%*JIp+H-fwd2<Nb;D5;iX|S`V?pB#3jx>EIG#wy>-)!VO$dQi*Y)F5*5BD2dZYNAKYrHws$A75dK-?nlxvi+13~}}kb68#FDvlpKVN5#w2&3!=&Mc+&X-l$sFxF3a~MCslLLzs+O|%5$tp&6eMW!^aHWby9eY_X=^lv^O4G(wG$bcE2^&kvSgDAj)9pdDTb|qsLE@jSgfEJo55t%N_k?C+n8X)jmx#kwjpM8NNxTvdbL;U7tO8tA*2msBzM2<paAVaXM|b|=<ADgYq1ta~c#Ezsjb6hK9@Zh$`}fl8C`rP08vW#apLI&8q8RkN#4tL;l8udb@(+AB;0H;3n($3{QXn*|PBb7NN?a6=y2Ix+vJ(Gx+)ZF)b^9V0S`=mRSJE!qfn6yX^!stg6M*6x&&>k@c%PN=T`eh3Z5<+8Wa~RyClo!&>wYCX8n<Oe?I3#Ztu)p)l*ZcuZlm2e=^40@oXkhw63~0yMkjN;XcSF$s$qP>RyYQXM#m$V6W@aAS9B&KYy~Z+iuyEqgFcX&UKLj27&#D<G|l60-lVI>i`b=VBDM-XY%z=fUN4<DFwf#1yQSw>!E{W@QPLSU&fB_q7uyyfezNFoIX$ou+y{_BvPRG1^gVd2;*GTf|5y<lT&L3$mxqh3ty6?ecI6F5I&1v7c3$jSoH8+uyI3zkQgx!IN7g@B^B~f)BHBw%xv%H9t9~ZF+F^X!%E~$kXm@(i96VjG3t)5<8&pNvX#Uy2SojUR6Aw-m56hEks2f-}<=T4v_}Y0bKfj7$LnS)M8>a}<!Q3p;D6ITW3>j5?v)f<fIob4im7<w;DiDFfs2fZPr~{)h{b-6Y`#4iw0wUV7_+9)sL5Z)9kr=u@da56f4nC9VBisbXLG)lh&O;*dl_dZxP#R4w!Ul4felBGx#gQq|t~Ji9cR$gW^}3Coy8r_wd@#<kM%OPV!GuPkAK!U-yR~=?Z!Mru0}~5VqeA{P{%);n644MYHf~n5A#6S5uk*Cg`EzM#4AFW-OWw!j!TGCos1%-K9G^lNm;ph$!}#8pkB=%d2RXnh8jtb%o8Iwv#_ADY_Byg<rR~x#;;&o({j#^}#G5r}eD<L<SU2QXc{YeUK)F84+(k1NJ^~2HNZC`tUD)5Uai&5^H9AsRZqtF^_p^OZw#8CGO7K%~PKb~zI$@jsy_G%w3LQpfzu#?~cE5Cz0tlu?W%C<W-?r=;L}Z$uc--z|j6hst!;Ida+uZPxJ4g*^jOHmzn}to_jsnV~#z}0)dTDD<eK3e_e|q_85vi%beAAAm$@D7OIb-qCPdsE8Ti?^7Omzv78>|p7wi@hp(ee?#gA!^W%mJd3HqQ9d7RXgI<cz<9TJK;KEiivx-{>_@l6Z;zbAGLKYMI4fnDTZ#`MSHY%(3{+p%see2<V=BGWuy_TZUu1lQqtf18>j8Odt4uie4{1!S?LdxjU7+aDWuD;-^MX6K8A{0$}@aBeg)?I257aCu_!WDkTo+XT*0@L2V?az2;d!=oA{Fc!Afv6I-64cW)c}R1yzK2D2JTpAN<9l~|@s6cnC8s1vC$fN_$1H7T@0ys@y)h;T_RQ)9SQI3Z`dF>q1=jjgLcl|^`2zH#}%qc!jL-u+(IFc49Vf!zx0xSypkCgLx`hf@{t17e*ydeI`^$elAG3R4i=owrrmWa-OkDPDRL35dGyn+6CG*(A2&{^ZG8;(&^_JYFfz&Mw|bqb1()_@!(OI)G`}j<1&X%E~J8c&vos+KSA@gej$)U^P_xZYJPYtBvUmi+JlkqjW&#2-IYa)$OeOrC9oX9itDHhm<w=KWL5yu}^OJFh#RoLmt3@#`n2id*Yl`ZWztBGlp)f3<H%-1mMYhHP$=gTb16Rh4%mb8zMRJGPVNG)4Cp|Qzz%Vodn2gkAmd2$~ti`AqS7{6D>-j2Y$Z%y!-$I0Kmt1VbFVuxygG6i)H*pOG!C&<a7@kty=Zre5u-lxVfT?Ue#g&#P&|anMLD+mLV62p^W`qZ<nXCFJyQpcG)=oplQb4-WRxf#IKqk->e$;x_Dn3!v)6L0B~?H#{0AYb2h#`MPZX>hh()Seh}}q7gBce<yczp#vvK~&c*a%=CU3X`^LWU1p;Y=ddv7-1{$~8uJ6#02bLNeBp0l}`0RMUv9EfO{;Z*#LiUdurZ%0=siUV{Ar}9pGl(8Mc#KoW3=tLqeAsPtX{UxSupfu$g|)a?HtQ;Q3xNYtQlCS;Kux14Qb_zIT@gi+Rwn5bM`!tX@dSWnvLZZqznd1Ant9o4oTlJ5{GRbtwN}{~*!k207mXfvuu^aZFyvVpP1uX|qoRb3NIvgId`&M0j|Py3P^Z_4-hoSLhQh|xE235Aa)$O6h`ap=h#DYX)GlvONBR?$?t0$B#AZUwyAwVg1)2e#Nh6PRS+3>S^EPHlzihN??kOmZ-vm=lJe7IpHIqlLUM-rd;1ApO9%SUDBGk`&@p*t8AIn?-Y}^Sb8ybCSR^B%O6Zq8e&1@BW6u#87(d*{fm)ScBA;m$&8B7&Ce2lOPS_X)9i*YnzDWy8Nw36${xH;ji7yVx}yt60KQtbwpEx1=i*E3U8klqcn0#OD`NLQ;yt<SsqCW%KkvxqRjL`i)FjBC&;7IB8rY9|6;PbVImD{iH_f5Fj*2(%lwFDr}g*7~JFD|BNgoHJPCWeo4}fDj_LqX&MqMcv>j7=aMf#Ze^SmFsom9VF7w5%nK)b=){_+c?cQbD?YO!aoT2rbt!=NMP+1-{}5>*M|p)gPt{QS`4E2DO`ULi2xkKxYDEe{V>>OYg79yJxOW|;%;1)2fs16`?A<Az9tTs+k2seV!ZNPueF37H)^o6B3c^c!+bS-UMk2`)h**b{EJYV2IFEQe?#A9Nl1%zD~%?{9E_mJtwv49r>*1J<zFACLj3gOz#?5!C6Ycd7l<I0anHpOv#S)<Vh$M~Yh{)o!w!sEW@RZAguLj-<2OG!ewB@<5VX-hWjM0+vt!1wRN~H$U*uJo{`0PFb~>9K$1yPq!K0_GC{C;P%3;flL-Asg<5f#-{=?Q754ixX3MeWTu_28g!Uq;|;)Nw66(^oJ+a*2rD+xi7PP}9gm;1gJtgMKm4mb_DC4F%22|5>Xs#bv(cvG-$Zl9trSE{%hyF;8u8SgDq=UFTn)PLlSPMm<}^_$v1@hQZot?z!Zlvn-obu0DJPwzzgABS26sl$L$L5$GEL$Q>{m&EJMI?t*Trw8WC+rT6S#Y+5TSUPYV2on?ABy)<Yts)R_dmOjl0SMbwJnmvU+UKnpHagG7Bud{vwF|wqs50Anjflll%EjNYDLJ6Cfa(H^hJ-Uz{y-X+2uM%No9y_Qr1&@FUJ_B?ccc<PTCqpWLk#_JT_d|RWcE`{1m!-=9%3`jrKK!s0`Y>Ar50~9xkOl0nc8qjQ=`$7bj}!VR~UMw<il%3z+Y_6B#tQEl{^`j+ZDA}A`)2<Y@+c1G={unSL)ScF@A~xS{tq;f^tbR{lie~HKj4m8ZVx~tGzmh03w;N_Uq1g!6ZsDh>cY{qkP$KTtjJ##FN=-h{%1Xy*Q@;$^$H;qm>|?sbUPmTtDa9V>s<eY+gEx<kA2)&P&*F9QD3mGyZzHu~n0QQ*5Q83e+RwVcAmUfSU*n*C^hf=3BGl<XBgTgb;S^LN397pa_5$ejvDsv<zVP7>Y<6I%*~j%%hAO$w6jL!eheBNgLn!1FEdnGTQ&YS^Bgp^Z3%0ghEps)MZ&DuiFJ(dnYh>yz5xko}>jG38QJx3V3`nqg<w@JeNuZf*ypkRmg#xFTpPiSgO0BV<y0Yy3A0)0qX4`wC1mPrbdEGp}ZtDFkw{2B2Oo|21_<2l489kCP8JN_?FQOYuki}!I)Y$!+NN^6{^+Lu)%miko==90F5j|MKz>t5Tp2Bn5S@CXa`-dEUT^MZWs^b%Ry9FlGbSj6?TqeXP#1l-0400@j8t9?1$OxjD-@MXEdc2N9QsKS#4l#MVbM+{phk5r<Ni+Tw9P26f*)6gr&x@ZMKl!aHzu(!E7R0<<h93QIwJ14n=vqypo-ewhsK`199)R#TBkMUv^3*c^E7zXuEsK7&dPfgbEgJ7O9T-w-d!-I>u~G#Q`96UJQ{}!;36B>u3@$q|SUeYkfYMYUeJJxG!DarG)WG!Lw7p>L{6`yGUNTeHINW@XB$#=kR<cD{&VRoRe}yqvu<I*OY^J^;cv@gGUx4k5h9CMe{A_@2*^3<ADu5lH~lj9s6|@pydr1p3og>Y=4TnMRX_kuM$o}sW3(_zp#=DTga#C#A#Q>Fe(em$FOgt72*%CA61giTpz?QIn7}EUV{!Yn``k|PhuvBsykq?h(`(wI{m5Q)lQtqSdbD?=!w@iC6Ei}KLS3zv=>Kw7f&x1?+Mj1p-xp+Bk8}$?pSP}vh_y509S^LtV2{tuV$^9a%&W$Zf?>|ZsxM0LUH?Q8CKjnIWv+d$FOn6K7O+=-!OKGct5c79-K|NSq1`bW7Ig$JfY@5L%p5$q7l1!T4Qr%uNH<IHwO=#UzH_34w`+k+=u}R<G}4FQqoo-)ASX~7#XO7x`}e9#1yl*8PKge1PDcS;tpMgbl&kl%67crezNLFh4iQ=kFRe1)4ob7;aWgh<m2AWn|f;2`(n_4bxQs!5!PwP_`Ofhq3D9GB7U(yBOQB?oMWa@#S&fX=dVXX4fkWr&}T7Rii_^P3Av*nh^fvC*N-8rpVODw9JtQ<@tr9ZMP|w8lA@grfZ1TSuw4{!&=f&br%A-58n%0Jhbr?M-u5Xu2?>70_f-DS*T+^-Kc3j1m-FS<rOgOtU_W+{xvpneFRoMvTh`HOnCCk&hU~LIY|SEXiA=>;;AP@9Me3N!xqh=d)OifzdGL9C58-Keo$BHdyipXj%J?i|^n!6@akS;jsbtw93F!@@A5skxKtYQ94asC=gnTKJ7KZsz^E|TLO7DQc7&JTnvuqfNQi1DL@hKi=J~Vg6I8z@XJYjdD#IW&It14}lo9DfvdBUwhIvQArL2O3pl-sRpt^kOpF}~@`GL(O>m3L8iui0lGlBkv<ewf_N8=%r&h5GF{`}0LP<Db?c@sWMUR}h@!%Ca=Nu&>j_Y!^IJA-FIPxhna_4Ug>WY<4)A3A2^QNT#o|n~yi**U3zRR?;Hy3ZOVaE?mHFW+`m_>>NNxa_Ofq;o!!>aj7J1#(9$XLWoFNpsbIcs{m%AizIx4B#!K}PKJV?lu3cp@gX9<C^1Qg6_W!RyM#?46~(!zfTXjE@=YocJD?h<C`vd4#I}?+0JHZ*V4O?%hX4*6Fb-9Td;vts5_`b@0}?!vKZ_9~RV8i~)jj~5iO8H%(Jyn=k)8I{VjWGmJ71Fy<5P-MQM*)Bq4DEbR&fQj1SI2F>er<zo?$7lO8a{26l6%!1o3&R+akSF9uVtf6x$SEmyepeA&6{A?}4%QzB=W$c_G4Tk>P`E2eUkt5@t?W2aguIlg1A_@PNEgFGl%(T{{30G~T$`zJ01%XFp!$B-;|7iO#~=S-uJnpe0krksi)5(?g5_3^g&fB$|_dfkKdF2Z|t#lVyK>GeRLFqNyQa_ynD@AD_d!gUP8n6Dk9ac7;By9q~qB=MizJ!LjukgWOR&-g*AQ&n&HcBat#ypF-ibgq?9n`Z0Rdp;!)~Z%gwi`mJxJh0_Yh_`o0%UGKM-dnaa>8gTrf<zbq=IFleR);PArRUrAAe^B)N9VxfLG{dV4{TcZW6iK?;;1JCqy@s!Vb0s~h6txTzWdte6euCVVpb@xP>NtneB(_KbI*@o~yrA&*itgDIYzmR|;))_!mr3oUFR`0W98+6*oyDEX7(4OH!j_m8FSqMgHKr(9MWgZew%D#UpB2Y0<5_jD_^{Ts;VYZ$LGl3NXtcCQ+_RAa1KW09N8AF%0uE9mt^@tcYYUr&DvO=vUk6VXQ<eQw#hc$Rtoc%0r~M?hd6Z*TqE3mLXg}C^wWOs{wZ4m*ji?@SSS+_dHXx?M4@&?n1L;p1AM>c*uWvinFkFQ&aCL$+^*8JZ#=VA>)Dq$2Do6vA9<3MB^q(quEi<#s()s#s>w*~8@a=ww!Zkw8SZbIG-^%=Hm|^d>QJvB*GT0N*DhT)GFaJ&}CilIYZwkA%>l$?I0SX|K+B-=w=W3hXJCV6Z?UpNJ>e?5Jh$^1ekEH}vu3#PBu`4Eq|Do(Tefg2TV)X7?T9WGT+CP-iSK)1$P|QpxKg!om@ojvKW)mv!f{|1$pPO0Jo;2XRUkNBg%rmR%2HPO=sQO!om<)dlQC7Vw;6KOVb9eAqH%R!C(g#GLo~!$GBMA}WB<8yq*CM9gukC|!!t8`TK5y=|7!B%<<-S8sLgKgclC6J;qAWFIbt#f^n=FYRuH)zNcGhI(2`)8F<?9MBi!@weG!N_bZ5h~c0fvvPT8WgusVi{x!HO5-zd9ZXJW-%@*SbDhh=DaT<Clot!nh!@Of((W&-2H%5m-w}%AVQ!c_GezqfUT7QuA%SeOWt&rv`iLx+<jspNTc6G5jCYm%exVEKM6FXkacTt}0B)vePqvTKLChw+a1e2STFd;fq&(cg42F>bzPx^|i#AtbrBLs16gsla?3h`&1YL7Dxte$+rFMGBe!lQmG=@p6W@hC<LPPu?~QJ2fmn^Wd%d3BkO*dVq|Oyw!oKdagp!KUm{pt{sD~X$T9Og4A3K1={d0&OwB2o%FJaewfSuTVGf)jHdoP~Clp$fse7`j8#9?@ELo9TCaLT<LYJb4m$GjcS{=PSsnnZtiM2|TfO`kYW73vrW59sIeG%>&@O;=>+R~ad`O3aTAkmY<UIaYUMoOD9VCpaiV_4A<HWOK1AMrW~5n;(@a+*=1B1JcZZ8uju78xt#<tj;amb=S8Tv~;?vBil!xAi-k;{T%s_aM+iRosR1tmNn09<v$9h!v|GDA&mycyXwttN;<Pc@m(-Z0n-U#dS$+8nMrjAW&%B6_W7$r*E%qH75C3Yf3obPralfR%(O>C=8`$sWa|I=fyat8v70VbX)Rr;0Xx&F@Uftj(49?fXcB`O2Irw1S&ixXr-mBt8zE)5~Mgp&BSU&<=>I6HV+_`IVpu&1T+)Gqrr4bg-zK#G8Hfe_QV5B6gX2dVT?j2wYVU@Kmn#>B$Bb1x{@$P*^DYXsfA!ZXvUD&z!2<<!5x)pgmJOd5kz4Nl*Db?L5em-g^rXE8~_sQ%AgSCyF|hT(YaD1gg$XKx~V2gFO_g=iJvi)D?=KC$$^Iewq4SFkTU^(?8~Up%;g?2*9fIhVuchYrjHTCBK3(fDD#L*N0l0BN@kT}Ui=0klJHgHvjAB_?vNWN4-P}WgatFu>TM=7&mU`~tIJ1QTP7KDU6RcvtdH+qNH1CPc9fMCqK1$bJ5g`8XOcf<yCN?{9u(iEk|Z&VWP<^zVWJKA$!N`Sq0$zA^KcvBZMhtdpWmPN`CIzJ;u}?@`j#MD#28k?c^;&|^~!C9^TucY5xFWTWbDH}a($?fl-M;d0c1jjA?mmdH18BDv(+k9Nnz;+OR0L0=+F-q5Ld9Qj0~B-ETOgxk{Xb9D2SV`d>bP*rPIrd?c{>o(9=8lo{HXJf*F-;HxcM~DcG}H6J=uCQ(`>9x$zn(HcL4&1qUep0*jW$Vp~Iv_-O_FCYOpa8VK@8xqG3V{0k$650Z7suKAEMgIbQJzyJMO^hOGZXuhc4y|?dMuf&yW9$}z--TW>Bd9o(Ld56<ZTs<IEUvL6CGN+5ymCR71%5R>xmp2In(&Cly4Z_dc6M}O>db`5SGb$}5L_7bBvsxEU!rR}U2cViqF%y-xn+5MJ;pcKJi805Uj!3cpZYZH9t*fin)%ArH-3anncOAi<ch$N%YF(3mU$oB7KXi<|q!)dBpGeqmVwhrJ=TRCaD9(FB;-au@WAig2ZzTLZ+O?lU<@qU4dH!C<ya4qeNt*9}(RSRWp~Knn_U)ISY#s=|SGR=dS@dj8WuUjel*_GGVc*vk34e$f?eC?RyTdb0J=p%Kiux<Q&H3bpcwUiK`#C0t_FvSP5&!ywu{~@pS|2}MiA=((mHezfqA%HqV-h(6UMQ6AlhJs8QuNrRUV=}_ww@)?8Q#1b&_Dc}{xFDGHQJwN`~r^{Jv)Ykao4;3sPw4|admxVrrjW-)4IKmp#IUiIX|-dDYW8JFAbw9bx`1?QG+AuW5G}Rj4Kc-^+7|0^$j(pa=c1PoEw9_=Ax1t%i9Mh-Vu^S2UZBaSw5KJ+Iu#}yOjup@AxAW!N}fRop-jr6D?R$2$HXsgIbV~ouu$4H&qq>@?#67bQE=y)O<D;-XqWK!d&GJ=x-++@qSOH^JBLL%ewImwe46MPyf*8Y74f2Sm!Q3V){mHk6U^d>~!B+|Dt*r{1M6TGL$U<GBOP`JIPeJO#h;E%6J&#i_oXresy6InU~Y-{r;$pDvky{5Vpgy0GS-_F}bpbZy!yr2)o^WS<zg4C#MACkY{pWVetpC`BN<6thUR$`|X>d>GtG{EbnuP4S-?L<=&g^jg8jzgPIG$wEF}Wc57Pv8?{RSU#6);g&wPb6v4A9PeU6;P}HWH;EPCRC4-{yP3R?VBRZyaEm24~g(pKKMRI}q3mLtV<J7WRW*wPyGTY+wO**3Hhir@h3M6mP#mL;oeCW&YBJjfW!+-{%&w3_`*Ob6)2V+8fxR~W6cG-0a4v_Da!Z%TM{wZxM@c4;pt|_oD(MMH&7~CW>SbdrZYhXGfoD7(Rw0ftn3W6?9<xu`qD%d*c5@|G-RVwODw0jAVORx|$ARQR&2mr%>p-!aN+3vd1N|)waPgby0+le#D8iVR@B%(Rd%|nKRqfJc|e<Ac`3Fp2@Tl9%W3H?u4IE6EfvK-=180#2#RCRZy_rZYSXtX7l-5V5z)VxdJVi>;kKoX6?fQ?~H5p3;9IzywA>1>R_(Lh1t+|-C!@zEe=Y$f&#5UZ5*4EzB6FZjC-p&;yof#3^(F&JHH2s^tcZ60CEr76rxNfbV;I~_&N4~&xDt~K&JyGBME+DW3Syg_7MPeB&2?C<B4%PrK_zy*Y1rI%q-@oxK&pY~Z5e_98GQt-C9O9plZ<?gz*gg3%Cwow;#w-tEoVkr&QVPGGC&)E&Tc4?9kxPml^n=FlvI5eUBWpB7(^4>ImG^*!Vy(3ZGf%QsPpf44=EHqr*Z$<eI8Abh_FyXB4_EK}Wi<UIDJ{YD2p9BbL28x<CiW}@>UkD=ilyN5&p0`}Y1S%Z1apIe!k#)G7Q)O#A0oFxG7NM=JqT}VmdY{;1&W>ysdsyeTcBQtlu)!UirT6OwxwSGzW!Jx9wfVH><IpZ!F~;)Y5qEx)2Ng&hhxV?~)?>o4CK%{#HQBMn!g`^VC2+BpDqP#VkI?$mK!0}f@EuFx7o}j^u^stAs;}T)f}rWd#m|bu?(EsAbUK3nab)oZuwc4EB4oZ1DU-r|8X~-PE&vF)J+nAX4$F0%6vMX+TWXe$(dTmvqn5t|eFgn!SUPNYXdl1b-dm!QV>|usWgQDgajW*NYsUv41c)pvnthjufZV%f!5Y{cTse<Y%sOsZOe{dtv68Z!eU?C1Dx7j+VF6wR6Nl*uqQmjyx?l@pbJDByAJ;Qc!i=LQ7lj&*{b1W*J;1xnZ4I!Fy#z?6N@8#Pa)HgKr;epliT#MEXnn`2aOnE|APEc5^pq&>^1uG?m7D+n^?yB^l%*mHsbZVt11&P`=mCzNnyO6xT#;dVaS<=u_Mg4ji8#`uEh4OYXhC&^Xi%Sk%J$rCS$c-=;ZcNt?Y4bY>4VWJ?VD<m+)zL@7wb)}@REqldimXCf5lO&3frD`kKg8ZA^~<<E!o0%%OY&PJ;e_1mI@KZ$~#n_7i#|wM*)SMT7mA?PmjyBma1f|T<6{9@o6h-oX~^{Z0{&82g(IU2ZBWG^L^o<kiX0Yv&3o;S2fT!C^?A}@Z#JB&Wk;Y9>-qu?C#~js8gD(Uou~e0Xnra&K;%SU<?}!?bFgiuv#LN=}0XV_5st*hG@}BHtt?Nra$fsu&DS9Wg=SX?_P?1#k%=WYFSIquMoE!fL0y_WK^l78t-0UIB#A2t}5U%Qy@?+tFmTN)*G1HZ#}F70-ro~sfK5?7|HmIOY8o=#QP<?YM_8OU|2l~Hgoh>xCU^na8FQ|A>)L25jv-s?TK`ppja3a&0**X8DL-lIwLMZU;`VdFSP^I-&v9++rgqbE_FajE+D^LT#WVa&a}jfo8T2u*<hId_7<Kx=AkNfe2*HX+%WKd<bkkk@D_<sFoM!oW@~<Y-}=>(hO@Be;(5GZKE&&8Pt-K`ODnMsvd*Sd`H<cjDTkPIs9`LFXOpL5CK#J^F~XLQ7}{((fcH9m`_R+z!W>EBha}!dBX3+RJuE#`;Mb5>N2pyAjj0UK>Mf9&kQq!%)!<mm$-|=z_9^b?<~fM-v6!oj!}~o-&=Buq`l!S^;Bj{~7;VKs284RC?<8j+(3T^>!dvXx%SmW0V}=C+WMybyisk}{3bEmE5tCIMcf{!p?MJClvt&lAaEx<4nF>BgIFy+@=nlh~5WcAPXxy*Db(<4va&37S37^+eh?b4m4p(!1YS!6+Fx}Whorq2r-eqj9Ug^{eEiWtgP^{ocEw11uorv9t3hQghV_X)wumHAuop4oJ@(zd%-QP-byfrx%J=nMi*HZ3+MwM*9@R{;k&<`gzYGE5wuHT6ChXi`Bw{M7w{0d|4F#<W|iWTVs8H?>b3^T<N(|g`T1jfTK)!J%${ctC`vJuqoCDYO`l-me^YS1lqJ?2KU0?2h5>Amsx?*g%oZ1GXU_igEKMi{AJ?egY_h8JHiG`*L+rxz?(Z<N4*q*-l|&e-gV-^|w1tp!{x`D-nStK$GM#1Yr?SuvqNnD+Ga`S$_$G&{N2rQq7;!P7C}Z6xHKi(oue5R5jfpApSLq72}wEIybeLM$iMq0#XXZ0cw_X-QhGpCl<L!A<d}uhu^-XVutkdxDd%w!c!HW_I{Gf6pDSS#XFxklJ3Fb<{R;G$}1h+oy<?mC>pztqU3v#YWw^Xk9IHgI8HX!$_-yuUeZ{{Lg3U&Q;p!P0wUiUy(#$6m40<i?@?VB|!E5lkdFxK$U*3Rcf>|vGs?Aur)78sC+ZM&9O?>)FtUpBS)?+8!~ep>+*HSC11V8tsI$#G8Jf8nlc%bt(hNsG<7ia)0Kb(23Z++g=3r1abV1UvI@*t^%<M@Pw(wltbnJkTHmE|vn2Ocf1uQf^RUTQs^DrLXC&(Ne!_;&Zly7}PXp!r*uL|g8@ZK@IWp0~bud|nat(A4w1g^v7kXE$DJ*~Qcl=JJC^6J^;`+=425_4TgP*B6AQDZ?uH#MS?)*dShy1eyy|wG>G<%gV#6ula{m8cHrtc*OPrPFyHS~?hALjsRlCp1K?`t`!vh>%|-nWj;yZdFa3xssXNoWZ+1km?NWmHjH>*U7f6L2T9AFK<|N@<l?Z3DJ>o7HT{M<o<1lWfrLgs!h;Af+Cp-lC8c!%1{L_XbMRM09Am10Bofz+xSDy5X3|!!E3RAgK9l=&e73Od+I&R#hn=w5tpD{kbl85vn8{>rMOa1-z>3T2o5mOIl_3VH%>Xv-fA_dgu1*J0-+H;fGJDE7W!DBW@12b}vJjwY_<l&+CZsnpxghNxJrw9tfym;B~e3>EPhXcw%9eA`kGQlFIo+bh1O!eOa#zJJZukncLx0fiy9XjpS)!4c}{SqtuGV)WVn4!kyp{Qfrl0=WoDBWQ;2FUcbTg^tJBmCW2xoHsr`?+ST@X0{67(q4z@raSidDkUwN}O=?cfKT=<4xq%L)NdskiO+tmvijW>yq@LfK`He*W5=biwzrUpd)iwa_vAv9|We|bJ)Y9m${CTq@+3m08zSvz=cA0Cl?D|^pIq+?j@K{d;p)hrK*^WUsk~|WdGnI;IS{3Y9DfwThFrdu=Qx6qAn-fSWVoC`}U}~I*>Q$Cq;7dbl_mW9}FBR}k*KQmW%s{=MC9zUEnZS&;QmJQOJxH|PVhaj?Wp<T73{1k6q<Lk(@Qf7hekm&>d0{toY*=0#b(3oG;8hS4;!sNnb`$$RSy~onEW5hfHvP|$)@g~oBNn2+DJo(7)w;t#=u8rUa;CdFQ*zC62z3q=U>08KX=Y=0YeSQ6bz+*vqP`M@pfu@inMHk4I=mEJ($RgD;Bqc`e|AzT?e)2WijGY3pj0Cdy3#;^xRq6$`XnaTNZcV^E>Xl0)D#mb)w@d0dIWv4vb3mD%3p-Mm`93xfsu;;B3?7(t^|Gs*h<A6bBcs?Pt_j$5*pRu8;A{1W~A~YmELvnpR&G68i&XLQ;k9f3Y!YOKLVUoPZ4?^mqb5hGIKilK;8!Qrf_mV3J~{177=JGo)et(;9l_s^NJ!WhK*Pyx0=d@APh>da9G%1CRH_7?T!-S%A}&hM)na)jcEocB~VzUk>M(5%8}F_@{?3OgNyF;{kiY!V+?{N2_MTGDmd;n90Nbk(tM3`exHjmS!p+!PLh$O90VjGC0gM#wJ}g<)hxCiJO}P?=<m4m0D;><5%<+kIBcxa?CWUm^z)8poI(vehQj=op_$J7TV+!MW^^?<hSUz=D2jxJsYcR>*8%s^<{M5Z3FBPP1l|{r%6i4{R}{zMS>;kcWvjL#JaROEkdu-~GH=F6abs9^bHQ)<f)qUhGRUwA@{2&E2`3Z8K=qjTHPP^n;_K9CNi|(Xd{RmCJ9efX4aasb(;((qc&@ZLv5$CEV<h-S%F9Ga_yCBBAOQ3~rE=`c+^obWEw8J8umeVd@sNCY@c^9QX6q*@9M~3@cMS<;-(Uq&*r0#E7tO!Ifu~Qu%FVC**NfEQcuTb6>M6zYXE5Dq@rDL=3oQ(_UjYBkI7CClL5BMIt<%E>&lw0s78<9P;OZ&9VaFG#sl~ig^1zlZH9CNoOMomi_qIbfgeWyIIXN|*xP8!7JW0ojmWbgyHxr149I0oUO_i9!)bd~))Ens=cJrie`}s=QHBmChl_^nG9*C90js)Q$JVl+G5n+1Um5Y~oGH8%#l3F6ydMh(oSZ4-(Z{b$!;02Ms%s^In9N@C5CksOCKuQ`EUhlq{o}BU74D9#kwjFf_-YCk@o$Mo-lgyicl$*d1XcT~j05(O`RXY}Yk(77B{n+;T!zqnL){}HKY%lJ3B_al2zXUvF%l^sa+gY;4xAvH7lti9%9&}MVx+ZHjepT6q<j2g}kwtGkk${O+r*!IXx>zeGqOylX9>28(sGgYT7PT<7Vp8h#N%9&U-IkP+pK$LeHWFoaRkyIEx}i{rIrA|!Xuz%GzJ_vqkk-2sMxxgq`oSChFSidy_5*<Qf3{ZdzYCn#R>>z#?i8p*=`sDWa!|L>Pnmt;uO$Z5v*|DQwaTcG?1@(9hP206>1yw(XEn^jy5`c{MOXYL<^Z5%+o~ksUM@EeOE*D#yYuz|phoOW=|q_zk0SMA1M1rC>H^ZboXFqfey?u7e;rIRF}2X=4<B{Ov~GG_3k4g+ZWBv_JcgV6DdV%B)Ze~+*zq=+FZj0I&0#UU)*X=&R5>2++w0%~p(uasp}kIqLn6l&1-El3zm-TGs}~-LJgB&C6X;Lo-3sx<67YSkiRyS!DW`CFBYQYcs{aV)xhK;igtV=MHqxvsA+?b!H}fb@2F`Pn)_!Eycrp^4_!sf!?8Mc|W=kX7phS{|1FzB-e>{YEI-{PquAcv>D=1o%4NQ@yXm0C{!E6O_Cs~x&0&7E?dTYXT55ydcO8o2`lGR7Ud7`*-A{g$YF#h2QHC~UNOt{oekW@;HK-JQ$oIMx-Qzz<*bO5bS__g#Hw$IqBuM?GHJww#vE#(LNupf?``GlYtM0DNI2G+6A3yyb@3S>>C=o2Hj*)M?hI<hGyT2Y@<LOJ_j#x7|g{G|rr8PAiv{y(VJTTaB#M3OlNT0IaP+ZtG;WZwK(=3o|hjc)nr`}+-yj1pPx$mL|#TI~n~aUF$JNJ<s^V1b0$v!OThVmHD<opF}zJJ>e0w~&?i13$c6eUM`DsaO0ddcb)~A|DdSxHG+315IP}wg<yq?~b=NO4>jMSK9c9{6q4U<_h|XFt8hVRZtMe9LH71&!{!B+U3w2j5)OVIR~p?Q}_LpH%ob*`R^SlY0Nv2XtUt>9O6j3Q9WmlwKu%i=&>}XiXhPTseX;K+^-;8i}R_DJ}~Xfy??I5E{$|`)%7pVSzA#+H>pr`aJ&AX^;$Jv!hX+x;x>Ko<UuMQ`dNwlP}w6;DQU-%%rWm-SCyQ>eBc9S`r%Qoe=O3XVboRgRS+w%r}OkA&8f6o`7dcD!YmzEHbT#~a_p}WLZdRbk4cZpBVz<la>ZYs%M=LmVsfBp&Yc7CG=yb&&&mN3fLcRwdPBB^+ci!_ovTjl78U7qD{rXav?KIg81L(I$y+Sa4vK5~ez^I*G^Tb_#WRAAgHtO%=&4Gl^tP}HCCZvTlfaqSOTEum*qscO$WU+1<K_1Q)m9}e96jGm%MHKKt_*vFS0Lox2ck&UNI>7ceukA(Ci$T1*jGL&9K<IfgtagFq1=Y&=LISe^$Zcrl`$jhC#fMTRj2yAbSY<xj1k4Ow9zga+U+aa`78oEy+bNCcvc+BaB4k!KM1$D$!m%>V{fq>ER_^i1!WDwZ#~<pQv@rC*?gqupqE7ndyefzYrIM}rAKlHIdIf~kSbN-En2wt<)kAOh81y#@4hN<2yGH-C?CxbARyYW+bw@ft!CSvrsCqUU=G0H@U`V+|F(s7-r%%!Jy2Rw-Wx`+P@s>dAIo2kpOG8$yng;AawS~Hjn&3`jDz&8?)@qK22BvF?e_WCL1P_0Xl*5^P#9sDY?jJLMNu<rpwQ5Y&VMYGeiK@J7}`A{{B{@U_d4N>T!O5kvr0OC6)M&_T&^F2ErNe<#*X#;Z0_F5D5`zULa&0aUo0(btG;f9zO6&gEb;<Pk0LiB;GydWw)c|>dTbr^XgiY_ZhX}-BwH4mj*iGc5*#&hd26Yy-+^g_Sks&fw%Jtm+o9=(3eE?sv5YroAUvgvNaxcr6V;F=96!5{VEX68qb!dE?n}Fa(9|^rI`YqUwM<cb1iY-=R`;jv-Lty}U0XVyUTohISVaTA)hh}9c}uQ?Y=|w)Am(gI*cQSgQLZHuZ@n_?u!md${rBty55V^1vpv7C{|5zhEvw@9*#fL%>Bar&=wOpS8DY%skr5;^%8Tu-F?;k?;0DG3gU-HI&g1s}m#$*_@VMVp;hHj<FR)3B67zWbkbbW{IfawPlKmFa-yS+uURX`*eH~t-$V<AD7QY-A<h?69QnNx5Nkm^MBw)cX7*hQ`XUktIQ6#oLh+0V(2wi5VwkYpCP_%dZ@Zfr<sa4~9F*}W_gVVe6_H`I4N9<?#+SnD~&e~ox_`4U?S73kpPce<YR)6bRnT2Dc)H4@Lty^qliC7FJqoQh6%3V$CZEHdXrcrI%h74BW{*)@BZ-;*J@-S<pVC(S}2WGdh>pFf~la_D@o&*XDrKPtk)kNEh)w2;<dD=&lRU7YibzKS$t%(BC!hV8+yPa_du}_xS_joD_2Vkh9N?_H1#UTlAT-z*L%llaScqn+(HpmqHeq_%|s)^9}L0RLtS{v}yaut6rAK2I^(GeA48Vsta^ezm6uEU5gG%8q25)Dir<b}owxKH6g@n_3a)mY#sGB$8@E~xM!*oc2XeU}1PseXaYv(C_sR7s_GWA*T|^#My#8`qVUm7-`amhz&$5P6#FQ;M!t^D+A}GW5Y%iI7Fe+pd9iw9Nnx?TV^^G9!4_k_25)76Rxl1k}I~5hEK)ojvN_2LAL2%bh|~WWLD2hedHu6-kNlx!<+>c)Z_w_686OkSN^cT&tZzaSE*V4C$!KLJO%^wg#-8EKxxa(;oVhvu%kB!4Efju!JM+5pGmBYWH2)HT)AH4In7LKs~k{j&zKL=i}%pC!uWZnt!}eEZUd=*P!RUFLp<kn+$Yf4G}!5>~!5iT={~qqsP^{qHKX^22|(-c-DfFK)7HC2J1$~Cl!Bq7Cs;3Wl8&Wyk!@%N(NOKH#L!BJ*hmZGZ*^RBRPsfSyQ;0jp=J3sc0^wUmy`#V`kZ(rv)8M)<A@oYOUNes!MXS@H<Ov`wOD7mc6aRv)T;1;a5YV&{zj_Y-1b@KM*CUeGk$L=4A}4JRFwtnH+D?mm9HtIyg1YBluco;L2(g$3oK~Y79tUd9*j@xF4oGEnQ2c8u#SZ)Gzd{<97MlL+Op}O1_sY6&3;z(LNs-C|Jts$C_#W@Xl!E#nx@tAk17lx5whJ2vfI8*mwtu8gJc1;bqj2h&0le5o{r~;>8KR_<b7P9`Sc87xQl9aSkL`8LKC%4o=>QpK)BWjy^OBC4XPYl{bbDKj-5NCA#1yF(W&wPzXKgN|b+^=Y8l}Axf~l#QM%KTYWum@0zISZz{Z@Y}S^O>itv-y%a`G(NLBbvD)rpE>Au~NjkZ?oX#%yuG>&<hM#binwzi(?0{15i*dg0UY)I<$_R9XcH2`9^ElgCKidtAW2j8ztl>PfK9+Jy{Vd}RvsI?aU7H)hOgP6xM9S9^IBZd+Ovvr8trpHg!i+q)@7UQ$1%G5>e@~w<#&Dv;!kP%D_9GQm3tV6-Q;SXW6?xP~ocA5A2S4Oxx6V%{0TRUm+fzjEM|l81^4q>1-2p-RZeY6`TOs<;1nQV@7O-?n+;F(8o)`E^ES5rvtKsS1-(~UX>3Fk|{4aKME*5r21ZUonEyYr%P0x=FCF^*){q!|9s^0zt6q+9uj<iUMN82_ngIE(X3BSl*XD*`bY8^X{px&ny57v66p6}~r?)u_mI~RNUR`Q1~L-~euVXO$kkC&g#)g#k_{PKSC-VB9Id&x_hrEcQs&3wtydXFWI!vgw}I{<*aeqcurub@rJzbei<CLc#?uA`Ggf@$BcZ!C?G$x0Mn9=uAcYuxHDaCaC^_?>Eo<u<6rVdvQOJ(Yb8C|*g&id()sWVpvzy)z^7RZfe@CZTF7Jqr7_vUV$SMbus%tijD4zDOa(woLJt2L}1)TS%_1{9)sM(heom%k8Uvcu@reopvSWR+SRed08m|63G$|6_0*dEuK_h;e6RWk7|?q_;N}nsIo1bqsMueXH=r*-s00P@9qxkJ?It8m0I9*cglbLAN2zGAIIHQW%#_tQerk$Hym3bF40&cUkoj*ySA^4jck*2XV*_>8DRZUHq|aS5136${Rtk)53bz_?aN8pH@&IK0$<SCo#5ut*nU61S2eP2uY*kW)iR7|ejwivTcuPfRmv^Dh*%-m>O%$aXyD#=AoE6~zD+5co$-_hp|z^r@rGM{2L(+g&hz5$aV={YXBRq_N7M<==~kqbS=&ao##2!UEM-mugVFl9yEdENtD2(?kfyzNkKc?yR2GtsmOmSAKb01`UIO7YstSB;B^Hera^zbcbOQ`1xY`Sz?$1}A%22MvOHhs8eLbiEPz>M~KnD)<bZpnNIonfJv;{bQ*<289Kc@Pq(5fvK13OQu$|`x0kpvCu`e_dtbRLB$piexu5X1Y+Mj&(Lbd2KXW%FSAhGz7a_N@=42Lb$Aw8>bpVOkfCn2h8L03zI=Q1!G=M1hU4iMR>t#Yn#Xi!&nv_OO7e4sX3EA@iSPOGa$iBV&DuNqEy#!gb1zi{gi5y-h>waRigaCGt_-xJd6q4TVhyYtu5U9oMZ^6}DUZsUz6hreS9-XI|(NF7F}J)fD0i=!TY(D9zRe3fM~h{p`g|fc;u7qSbCYbOyYbY8<U)=^B=?89nyjdlHyqKj(1O!gcMSy;;W^emK=_KD06VB|5Hw+zMWx|N4InAK0LtpdP9F+v4|0%}{csZOoku^u-pxAKQ|SX366B^Vh`TV$)yz{@H_^iN#A3P#qPhxy6Bh-yi0+_k_9~(+Clc)Eb<E1>^0vh3#h$DkuE&`2E!CJ+T27?@!)eytf?}3M~#V>=XD~i}y1-fYNxt!TdeiBS+WRibo%9IT~B*zdui|O^lrT_-&C$fRZp9|BAu#D!61hTO?QKH*-w9#pl`e+4R!j=1Oob{`&)T`_JV1fD-{o`fV{eygB+fZMit+ROE@o7Z{s~akUUqx1b$=K@tqq{Be3Xxtz2XE~aU54<7Ymay-3OE_!BnLIL@%X`%0)U0h&kO0yY3ciRM6GCAXFc79^7JX_Uba`NZ&66vlF^}Q3b$!R`q?X^2)Q?+%Av_i8acW&a9T)Mi`i3lKtZ!7eD)7I(D$z|*0a&dBfbv>QiPZ2y;7ng)!?Lr^MRL~brKTN{!w$Y(igFfw1%R+}Axtn^R;0(3LLEgBlzVok_QXEmroFfq`H}1JL|2kisTv!%5)9_B`AE%eTY}-$L=DR;kuTg45!QsSy#xa4Nx_5ESfWmuxWVh2gKGdb7zGOf6b>@?<@PpRZn`17WkhW64#0@|R<%z;>M56k7HfNLB*<^n=7avY-qC#s?_bp~;GxC?%G<pVS3n_DB1L@y47t_|ClPeSnDNa=l!eVkhVSK#+Sr6izi`-8tO%l7!bI4G4BY{V%D>?u2P66Y-Zj|q>qbka6t6_$j0!mB2dvSB^_pCR9qrZg6ScdcgfB{|m<?-Rk^=Uon98SSyx0_v`rgJ?M>jfdCr+<06m|d9$Lt9sRIkl<5wx_$ldjI_00-;0w^1p9<*03NgCUg7353|d|$xUnW9tDbzpC^YW&NHRoF7yRHNfqeh-$xoa3LV;ZH1)`|9^+zub2+n0u%z<C#biHT#Md>|7B`pvtiTsqrZ`o#vIgs~i<#X|q4)7G-Ue~bmRKH(!+o_uO5MZaa4tT$3=d&(xUfVNzBK==t!>aCi=)?WJ?0ohmg+dYp50v8rlW^_WFR1{Wc|}vP$SXVecncEJOI&zGz5j-iFh+rxjQh4fib{L@@Ak|^8{e0gkva*$t6Toz*wV4%XeQeFQsh8J%9&7rsy}PHh)FE{Oq74|4a}Oe{mBE@FW&sBIQdh1LFCpNzFS#>@SY4T!I)s47AANXwj;xJ92zuDHtHjPBt(RA5ET(Vetl&3U?5BjE*RYRlqW)&Y>&rp+xZ6F7SRhqd|f}bI2)h)bSdos;1ASh1ru{0lw7`T-Jd1fFK1#mXJ<?4-_L}N9Fc}`TC-tDka<^E=&SjWP8UJ9HpF?63Vgk8mKZP0|PD<2|P-p8D-#_W!ng$C{&{QiyQ#HH+iNU5-DIsn2aeriq!8zS6cR|UMI*;T?kOKuGoMIxT^qc;&xH|HXxV?cPx5dXy*)6El7fUVOuJ73H&SQb@s%f#NmYH{P<?hDgZI;30y0)<D127ZYzS8d`{TGrto|h$48>al<3al_{^yiM*8Q$dHRrf9E8&Qc36py=R_MM7_M^`4j*RjpR@w+nN&7pO&iIAwABE-7H|69u8NG5j5-yqyRXh$tP!q^PRqp<#>;dvIdVcC!%Z2Vaobz3K{Z%v5-bu8_MTLF(@!QB>`JGs^e5MIDzZLJE{{$$RHCH$v>;MIez&mm4z8UyX=F!7llj8K1dPzhp&{$RK&upxy$eLnFJWZuj7(=7p@#!RveIQ9eLS2^u8;8@hAPWY!{y{!>v~rXj2*LGo!c6MoxE#kz1hB*rsIA8`B#?usfKIDZCowp_Tb3o+8HyJ#M#w}eJdGLZ#$fQF*{)xu48sSJGG610t$f09Z7t6$9(o-Av!~ey?M(g_LdvleAx*6v|t;tqUJijm|R;Ov48vJ#4+<7J2+WL09+S1vRja@!R&A<Go&Yu036buI5b8=nU5s+L$+A3UJ_&ccO*HJj#eL{NWh?p@{9G0C_khbNTE_K%iEq3b>tN$Bu%|XDrpT+=6H@OgC%zdE|WY<r%#dq)Eux%iC$o}Bti>Q4hF)of&dl#FPsBVEF#$ly_=x?Lvrn+pVI-7*Iks>3ay5~hWP_*9&mrkOHU4fFo!hVSY26l0c$HnO2P}|08Dr&s*o<I#A5|5H(N<t%Z-nR_Hr{$RiI%lhf|T$kyR=D_`=L0Hcp#$Gc(z)FKl+0h2x)_wbJ(?!)uS-OhYj(>t#<y2A;B?obz=<Y_PFDHa(l2-MltT#G|3Ui-{*pt-!#+ry%g@`E#-}cjuDJGAo2&>+$rIiFs}taamfE8P~q4&TYck%W<X&_{FRXNc%ayJh_<I&B*lNaCRMk^2BV|)VgM>h83)Ze_u~79CKjb!7oqWY@-8-;-uCsi}s7n)Q)cA{Al(^C=~;*qiR^%uu+AI{?nGe!7wy=EtsyMJFq6ZcDMj^kLM?PU|M3Usy=-64!0&(bGz9j`E6$_X`P;&PbdF6nj2MPE@8>K_ZXvzHOkA1#{T}lHtbuzB>em4#8>!UQJ=Is$6}<z`oov4Q-1JhI{CwHN2D1Y?_!wWNp+?2V_E9^2TUMU_)s&vrrf;0->EfRIPiJs2ch(+D_o;BOfG$jhC9=wJ#xFXAGe?ic0M`8Y@0K=7ysM2jfPEQ&N#t<(@oa1lz-ZSQhEPnm^XgqT(oUWwo`C8TQt3yP9`soCicdollfdGzHO67wvMvA_+VlE2Un*m{9fF6mEop?qv;8YuRqk>Z)I*4Ie>H@s`+Aa?JtC_@m+<Uz5V)R;;u<Qw0ylh@<>?sH#e7$Pi8hqnKyj->gh+j;Zs`;M6LLnP56n|qWO__e|}UJz~N1p0J$%{=V!AEza<e5sevJ%x7aJLBR|onux^mE_r`=an~Rg{qv;G{EG`60Kf8$#89fRfC_W@+%c@zjS`%$bf#c!H*m`x2Yiu{`-^}yguV4No@o0zM_2uo>SB5c=i+2rW;>I%;matGvoq5cXZBEh2`Rr)Au%W_uvg6aQ`&q2-@<+h4_4U+VMt^Lj;@5t(i0^whcWhU~R=1OET)AQYf~ynvxonv^*IT`CSHx}$^_=P1{%vaAOb*5NKJ0q$^~vS2jeN(x?2COhnJ&#K+ZGa8XD2($nZlby#@GqVBf5EWM?7n6-M`J%ciH;l)M<JGmzQ7tf>VoN@J`ehqqwFZoNBWbKmj`YJXfM;Q3nRbX6Id<9@w*FpVkz=p1fY%EsCoSO`hG`Jqe2^>l3iL5!GN+PZehIU7PERuF&bnz2hYf0q?`dhvup4XU->Q)7Zyl77wi>TqG6adOw(0I?Gr4Gxs^WZV6rA;IXmC5A3<kqlb(5-}#MCxv@f}nkIS!Ol`f?V`Wx=QaG8+F@@NV7xt}rRrk!N7dPj-Njowhm!6pqUO2cCO%dT+j=r$cU7TFZuD|*hb?dg~fTn)oU#7MkK=`4#4a{%xp>;L+s_P)Bc&(j6O7g<*Ek2yLs8X=cg2P;#9z~>Q@^xtX4BSF!3k8~qH{gl=w)jX4fo<y3oN%bY{_p~G#nHTDUqKkso2A!HjCI1r=ZS7Z^=Ud>_(I83`*_kyjy+VO7!rrQj=f&<#dLu>P;2&q_{!qwog78DBXq_gL9E63$ycVIS&7`R);)TT&Sy8rZc2K?@%3za+zM~E?9Z_^f4I56Ih%Z*#FK?kOCi%Q?a7qWYru)pd;EIBD!m}M#6!HkIV5D^&QdWHi+$J53(LXDiATc<Ya{}7=8NmVjxQI}y`xUh*&2!2;Bv9Q{K=I#Iir7iJ~=(voz8U0t@X_oZ|mW7u{iO8$o#`!PiE)W(+eIE5DdG->x<cLHn+|u*XQ%=n~x`6voWqu_&^YhNS19~3nX}sz%};83bP<Kc6Ow3(3=D?nRK$OQL#+rOtmO*%>MGli(~YwvkNBd@2$g=#lkH+O)hIaz|`<Xc4W&MjdR`1{DX&QH8?ki7$Eq+`nP>)S6kS0a;c!?DZzfJyDF`DYrHg6Zf3jguM=kYP||R1wOvo*RlaYokXrxM>a@)s&}*YFKfIm^qN^DFVtUM#E^N7x<u^UKzVv|V>-|Szr|GF)DZWMlndx-5ermy#A3ZhOcqEHudZ7u!V#63*>Zt>V9%?zD<BF}^ria!5?1D=V6nAvsi&$4k1RZJM$!zGgnJ)f1QS4N!vh2MxPrb7EO+SStn9IK6eY&>WS3qt0*%l1N68}7dBDe%#oGNE7)*UJc7iTQECr3BeY?v5>=kIS+B0eOuWIb=H04xe`#W+09GmoX~F`l`53b)eYe79|$_;ipRbUr7xLoqea4ge}DNlL@R7Om|KU%Sp~QJ*2sr^UsQqcMB>=R)EN1+^fHi_1FCXNG;gX6HYD_V@(qV4MKOi%1ngA}lTz&e+k`KSTO~lD@^oS5lgk!Z2>Ux#G75NVc$tOyHd#pG`bB#JRJNXTF`{`RPcBXDEeLQQOva(t_8-(lYb-wZa^;GoG;9aZpPtoEtAdg+);K6oKN_?Bnz=1$EJ=WmmhITR53GVyQC-Cm+q`7qj{P;~fR1^3cf_5X|PYXD3s4pgN(avEGfFt-OB0rMM()uf5b}tgKx-i`Nw|ek3iY`iJJTGj?1C;_U0qpEG}?L+_h^y!kl6wMy`hX~ALOx@KCt=hO3M4C>I0XwWpAcYez6oV<O@D9Yn0x}!TXzGORa<ljNIr9eyN3r!}mz6SJSI&V;4|K31I%C<qg@ZT25Z!D}Q|Gt@C*+xE+fQr8A@+(p4*5%jpU@X~)U$tbMm`NxMQ=$0S?CM~0B<F!ZNjtUqaK+nhEKR9>NEU?*wArN`i`lgqz?7WQ^=S$cXm;gx2X6<3mwo#N1y$f>WrQw|ThR-xtfcj0N`q;__q;q7E4*}lUbUaj#fVYK-k9<Ii<z$udpjrC`1;)SwXBCm&Z@M0#O(UUw^L;Vc+%5DH+_{l^FwyxshJ)-qlqGlzBc^O&z3d6IaJQ&U>8}?q#z^+)MVu6UB>e@^<QI(n4tFM;{W~M|Ic$Flt*^@jbcupJg6ljWA^zZ>{jMf=iXv|Ge3WI#CY6T`Y9LggHCq~asD*3{3SZG_wTP+@Uf9LZ+l;KSwQ{52QE&Iy+yi6YGGfW5L-11w{<?VXiILJg?C;kcSmZe-j;~rCDzAl>o4C}9>DCcnKHU8%hWq(GVQKHO)qsu_qR(b>Y!4252Mu5^Nz$H36S;w>AX*@fpAZ730EdeZt)tpMewAD7XK-Y`nX*gSMt!}oP|IM)T;`MHdd)=rT3wNKYt|RT5Rg9FV_w%AJZRzF@F_-V^Wp`>4rd(pm7C-+c8cO{#N=obv-BtP+33-FCFl81o#!vCj>?yKgnS0Rzc<%q`IWS#GMMA!yqeBc*X7%sRLpJm?9}*cS7l$LxKW)F9{=H$89Ms@K?2aLe;>}L9hl_sT_$Ymfs`dMPnbDhk>Z+dCMei3Q@hNc==zYrwIm9Gb3*QQbM-mN?`lJI)S%_m0rrq1+jSe2M`Jr4N3~e8A+u+!;$e<1OTwwiJwv9fC3tP0s<WqnvkqkC5i}<R6y*{`8m=NfRVe9`U6Ss!fPV!Ut(v<Vxng-5L_EX1T4%0D!oLkt61l7sCs~+K;?p<B;0J|k$7M*E>qkuaw)Xchz0bK+8s+SgPO7tp-hW|0%s8W1jJ>SPuO}xAu`Zkqsok5hO;A6SeE)^0%%CZFb;hU081YiK0pPE=LiqU2qTg-NLPv+#9Coz#+(P6#rY)H@u&I{Zo{x3B|=Fe9$Vj#TR<yyNd)dGw4o{%W?j)80s$lTm`cC|wSyc@1z09gUPbRs;YG0_GWR4;0=ERQVV(o@)e?cvgaGdAFY*Z3*kEfAs}^^$xPc{S3&ok}Ltu;%u?Y{qV_767izGII@-wzDyOF@@D-Xm)nj&^a&{k}a@N{;GKtlim8xZWJgmEEb;7KcA0#6uO8it97P)MKz>R>1;3LuaW9ZBzl2}JIiY(g${J~B8cJ}b5ly`*AjaM%<;5(x)08k(s{LNg|CdYJwugu}ybrThUb&_Wz0r3h+C0g<3&Rfnzu!Q(;Eg(i_{%)c38{+32!0#PFDA^?dX{2&2=m#8NOB%e4sT9-pb9<L5UVLpteU70#S-+1vWgb)xPfVBeF8KO3bCk?tv4-!!?O5O`thT$ARQ$#E&JVR5Mg9`;C1EUDO8^l*ASQ&{92U-&7z{iPkM{Cj|Pu{i!AhQa9X<tBbRy$?tx?|NV_IQK%W+1x#6fVRRrgYQ`B&nm~6XNLzhluxmBz<yTX7-t@^AIjLk$pLk*v`TttYk>-pRHFRK96q5qNeu~)#97SdxPtvSAm0`AzjQ>q_POF!m?UZp^`+X#B9ylN@oD-XNqn8n^jpG_3V<}&~0A8HiUn$vMy#fmqI4Q!NuHiaO&2cZDx;B>(|0%Se{9YKRP~(=o_?d7xppYjrOV3q6-{H79vC^L)oxuogA5kv-eSQi9K1@)Z@n2CqR*}ZTCz?&}e<~GwU!>?oEO~%#^UBj;cl|9jYkOd3Y<ota(TWk%9@I`#O&uvVmpDy*)q?nAg_w+2S!>c|e3!W-)fe$8%skm&bIO6=1_*cSEC@QrCFQ*T>}b{QT0p0=$<rF6%vHEO0XwL+P!+%wuQxt#-`Q4g8P_0A7QLII(mL#V_ib9t6}%+khl8`L9E~&bm*D%tgjp&xdn*t|U(DoP?_wpEJca@YoN}31Z(|dwPy%Kd@FC5p&9}rThH}yMkfIx@PgT&s}1Wl~NVbcu!yFe+FjaFk~FDFq<`WEq}5Z`0iPn=z4l{arN<Fa(u4KB@wQe+4b~`&nznN?2`W41I1FYspH*Td!AB0x_k*UFVHOR+hr@SQcrZb8AM*MLXeC(U)ULolYcjaSa~SQ8eCtg&_?9Fi|YXY$@LZztGoID91dJ}>%R%xF_dE7sM(?F=uj}4%5?R<&*jtIuW~B^hFpa;tN*5tv#;3$#xt25dSIy|xAgimZ}I%(`1oJbOOM^y+qJrCoy`c;D?6RZ6S&@Mf3;P1zL*oqp2&bF$HxWF51EQ2Z!G{oBs$=b$eOXSi>hK_(38Znc=Ks%UnnN0Rf`mAtSzNmJ$<IfIDeZ9R+wvOJy%!f8k9;;e}19NatXP&UVu3<wos@>-cO_g3tFrIRVWeX8<*QMzxnG1GuVt_Y8s?2^xFc!3Ezh6G7ZTwVz2{6CFr<>SMq?+d+B^F&JeXLSdb0L*ey=P!;mN@K#1?O#5FVMFPk%F>*CCkL>O717C1CrvbwscuHePwNaXe4M1X&4-JG0FNIS5>D*SMBKE2w#b8`>2TuwY|G_thF&80;h`<7(7xjvjVhta$-JrQ-i!H&)CDFGU#`{>NoNd`I~YRTF5VQn&ig)Ywseuf;2k_n%z6x*PWT>Phl%Nueg_V&qerR86ql^s~j=hO5`nrc!;T70TYZ@F*A?UP55H3vR900Gksc2mVMK7FoH!@!t-TYR2gemt>QThCmh&ml}F%S}W0d1m*cQ1$1lDZ3?n0es7s#q~SOW^>tJJ@8epVWnN&R}#uNaZH8jr6cbI)|5c2SE=)TDiA`aKJX!%RM*H`Q<Hlvl^By8hPmsSLKH^F>h1Qmf-}<oQWq}_b*NgTBvDv}s$Q2>8T9Q7o`Z@`BgqT?#*$nRDiXck@1D(H5(FunQNzX$LukP%G&A+zzj#5YlI3Z6_aohlLp#n|im>Xs53KcC#?#x29maViFh%-pUAow0IA~N~4YU-c%j2~@@`3PH=@JDvufer1>F8pX61r{{@)X#+ibAGKQDioWf^fGq2;je1Uzr{nO7Th|nJJVl(jcYS)CqA>&LBSz*M+K1ao&w27d!4JK&{{-Cr>S$1luoQijjO6@nK@}C1A|)WKe+?QC)?KUnZ?L?0y0nxf~t*5b=J)TGo|x9(En9U1)`1<(EjBYmE^XI}&I(fMNm%;epNu0}ko~2$krTpyRKwj72|=fvAAR0Qo7fwk50*(&EMH?@8K2eh}7e$3oAkXgPM|+#sfGRPSF_Z)J4)3dW^?r4e2R-=(;1N^KDnV<vfG=_Ei6V6D%d=tzHaMrwF5#Y+U(qsaTaHoiY~fy}x{l0BlRyK9N=P#bT;9pk=sIq&~dr7tGA)=vj@<Gc=HrCGLbYx1Gsn|13xSgP~8gAdDlBYyM(%H2iR+;aiI>5RMHE2NeJ9opm4CA3~&w?(Mi8m3yfY&PEo_FJ4aKfGPOdMPBUu8wa`6f16%-EpMNioc|yQ}sN+XN@kY#rSrVGQeX}>)jCe_lR?0$4+QxMjD()@E)Z`as~e!av%1lDIJ(nyt&-JYGPa#u*;e^5)kSsIu515>iM5JYrG~)W+x|!3m&|_=E42l!Q{ZO?T%JQFsAME=Kju0vYg_;eoPuIkB)LoYz?HwGT;A#$n_GtjJFhi&>b3L8UfH-jSlyS@RV|!${DEjRy%SzR*X4)crtAcZ4WxKiYk_lv7)J|kI}y@V@sSuErrqlTE%|A$cln!*RkXH@V<e<qV$yyyP55R5!%aGRo0)EAC^Y5gZz5e=F@7q@yg=F9zW?DubrmwMct3VrJ*1|Uv1J|aY<uTcFT4%wo@3ppAFfEo-Kc@;t??+fsl?(l&4!S0J6Eyf%NcN=Lg9@6wP*QiG8}=D!cJc*ezR!sRRB=<PiyZJ>4f{UiJmGB1+S1yD5XnRhrt7mqpvhwTj%ndQ)+GONHgQ#}^)9NTKefqPzq+(Wp`^;CvgPofP{`I+ngpjPRguE^KKTmr4c#j=6N^5;JHrjTyvai$X*(Zx=oB@GgQlPpautiaPGe$~7{X2qQI7-FPLZI<v6zz9J4sajg8KT6W?$ZHZD~!FkC@B}*0yuJ;YI@DCG(A%GwTQj#qS57UPdOsvj;kmXRo5PGmJYw56IW-VCQBBz#AkPa75E~Q(@iRU=@>7g*l8AVrhB@#^0elefcSc~(=pzUB8(UEm%MFB0*(c8vhz6{j#vRgT>bfG`Ob-t}@8~TlZd(f=|5A9{)&`ux_hT@sGh=kiEsmtG7eTWLy-JWoqZdcB!JPy4`xx~CGV79>)@A~fdM8Lb3h0?t=X-B8*Sfk>)F=8q4*X&5p0(oF+oSj1C+e))LuUSk)V2L%f8pS7UA4PFtZ?(*G?^v^|J*HMEU8cL!sh*RJ8=Q@erq<C%B^Zsl5X)>Uiq6DRw$VAq7+lbQyu|VDj+|o56UDeyyfLaM69VxGyVekA7K<-|lNi#tju@i}3ldd?<pQ5pf1!_~`~V}PAAabLZ~b#kZE|UhJCNZOp$AWrW$`}DFxD{E^`c*2V3RKmQ>y;lI*hIv_M=^+(dPRiu&SBV>bqS_L=laj&3jwOMBNtJT?Nef2E&tFA29p<?H;xJb(>WviCRXyO`**l6a19$Y}b3jM54QO<9TYPgDQbSi;U#Aj4a(eJim2e8XVewllq#N5>%|Nyi#-5Sc`{%FdBq5*-X5u<NB3bVV%I?4!!QEK4nLW15UUeh&n8m$~`JoS-KSztXAO^i5!vKJS;1l)IZ+$7nCyV(iK1Y9e-uM*FtCeLU=6KVR(c;EK1nz`pgc+2?{TJgOPUIxc0)KmG&p1@UautnNr@ew`}z_X}E>JI!TfHabU-x2+H5#Mv*m`Qb|58q`ztRkq+%+-(x}oR*X6uZa_FJ;Kvkx#xvqU<T^CCw+0;}3M-efgb!=kFnC1YyeR)p_Y85a1L6a(-^cuc(}=k5K+wAKZlPjz=j;8wCeysAZk?!0BY%e=T3s9JQ{1vv<sCexSb@WVJ<q#9Cs7RTGolK$87ZH*G#N{K2~>kuN^$|+a!CJdXS(N=e6S@uQyhomwL|nOt1=!~jb>_L$;#q&T}uasQ=Kf<CUY)ZtW@b@2+5GpD!s*HK24?q@zaSjL?=uN>Zr*eXQ}eOrAe|qQipJ??K0_P-uATpWiO2aiX0!y3-Gt7u!hfp{HOGbD>HYW$1)jo7&PXoC$VFMS_?@3m%*{_^!!?KD?tU*PSptcSk}TJMcr+&%)li@vPKo3SP4Ma*`3G{5Wg?|2ZNB^us-tSdALWd0J~L;q(pA7L%QqxaN$pEe>M~INjCrbZ&etJsN1X!>x>qXot&(QNPTP0>MNiamt1>N)`va-U4Kwsw%pHscnYs2PTPI~rfy)QyV>p-^vt>AS32$DRcn(UO!S}F90LPY)aRY^2-h~#u%WEEGEzG7G~@8Am50RpVO%OEKQf`k>hCnLSeQT7uRD3dY-8WxH<l1ZUe+B?&hya8{7K)sgkkFp&PNC|?Es$!kZ0HXc`O^Jfb`qKjIL1cQ6WI8yr_@g9nWO9-TOYjXB3cZQy3~-<)5y%=3gJy7FV8Y0B;>)orbgQL&GpzA9gM#PJ0!ap2H@Qgc-g{|B1T1@S9i}8?3G)Jb%@PU*R4Px?}&sm6xH{1?*#a3URX;lDq)Df&ZMSHG<w*C-pf*`ezkUbL?epDg_30f(aWo?LLxjoiL`g9$wP+8L@FvTB2^Eo3@r`SAjO`mBT<b5c9Wo#(sUaLXzJahv&*N=n|TPDjXXXG7+p{eO&XF8HH$Dyiw}-9w5<1v+5W2T}l%s?xQ^?G&%hYZ*3A9${*}N7y>>xCYKX2TO^%cX#Z{sxmDk<6LOM&(xMrMm*?j{^ksfo%TQ#V*cZJasFZnyB9~U$1mT)g45TFDNkW4e06a#0N}rr91pCUzW>g81u^-ytEdPO_m&yj4A<MU3QMZE<(WqXVmwS@xhT+Qzeeaj${QI%^haOTNoUShcck4h8m5%Iz2TiU-k_Gtt5Ot9$_JL7XlX)#~`%JJN$a|l5m!4VWHa#qr@5Dgdw@2Ya7D+<J_&86__5D0I8%nb_ICR6-z_uL18*F3X>+?M<gl4N4<XOj?eIaYFuq)iS1*&31X?fVKs}@i4XdPdlH!q4xKKmqfF08SAznJpxtf4fE@4i-!>q$;)-=HZBAkoOINBd^yT_~)jmI%#;Hlp9PlCjZ@`gYf%H+$><4o3FTK)|c=1pD>}7R*ni9$-^+hRmM%m&``zwy?zuS_9;9A0HJg7MWD3uu1uVE%S8$DiD_2>PgpASww~$*qMQS@8dcuUnF^L)$Z2(YTmMQ`-`{w(lFL6AIB2<L44Q3*664Z(<+k3eLpycQuB7p5|;_hEn+ytjU`qEmY^?=IuI>gEKUmJurI}YjM}j}GvrT*B9NnpFAvNNSRM$~`h{Hw#{PZdQVLs;(9^WQ6MzC>k_7lvX$&d0#$i=*1?<qk5iG^2+>z^C3~a;D+P)Vn$C)sn0ML<g$>r)ku#HvrUF)Z2KtH#0<RsMf-`FRbrm8TN8AHgpt<WtEtSV1t+jDb0yXwuhN$N$WIJKRas8zlVoPWu{2K!~}g|pywGNoaC{p^`b_moDWu8A@~G#!@dLkLOuvS4sUb!?wDO)54kx}xVp*#5=1WDSA&<n40S5k{30c4`HNYoOu6nXEy2`SInKIuqE?^~>Dee@d_AfH=3De?Ye8#`Z;H?(=Y9T{1js`|Y}ch*ATPC-RSDipVLvMormQ8SEa90h31X4?ufsS_ED5PB?A~OPgC$dC$vEORHlwex>UP{L@Y{@O#*^kz0k8q_zl4xQf%*zjY&Jk9;@?H@SIKv|TC;K8&HTp{#2h%-P@U${fhu`R8n#wD?qF$N$8!Xth{A3W0tHSFmTFw-Bq`L1U>6Y{liBYk}K9<)$7`41B8ic1ta8V&)(Y%km#`0J#A(NwPxN$G-J?FOV2uYvGkaJv&dtdQqaHlZ>^LJsDXJHMWT#%q6P_8?n6*92=2+gZIT<9=bN^KhYs~+y2R=Ceo3Uv)eFyFa6=<wmv{9)DU%WZ)Q{eM^SPKcyXZfbNEJ)gQ0qZ9Z>XpW1%2*1-$AWzXzmZoVvX7W7|&gD%csCBeq*(0HqhUbZ(vxZd{Mq{GUzGZj*A8De@)Oh}<#0wB?Oto@qFm3K;C}8prQtwl;gX%5=9sHj1{FtB9JqWA?(&)bZEI*JWa9R?8+<vFO<FsPUE3hLk5oUXvL&ZO8t0&EXM)&am{qJ^S0YzXSU_w7(<!JGQ^6{mtxeZYd$7pGn&Gw_|_1_BXM=J;PZDE858{HDn>`M09NmL28Yw6qfFYGC;a$WE=r`S>BOY^>Ca4SWJZs>%kO>Gez_*Q9c2wCi>ZbR8viDG=Yktkf-$L(o$j#Hz;1lmeq!Bbflsn!fa&EsWg<EpXqOjj3)(FY-N=55^{#)5{6d38RUmFU;D~;b|9CBX#vY(jM5q}1sPC5PKYl__le)en1(7AH7=<oWs*PRYr&`rX2;(GaWNvDAc{Z{j>aM>fzX|BGhQ{7CA5rGbS*TT>J7?#obuZlSW-ZjRG)CM2?NTN5VA}wJ+P9GBw8)YMDcwxP91hY{=)hIj)Gg%DxwxRZ@{-^T7s~9C0_=oEB~f69_tttQeb)z3gM+A7e?}lxbR4FV1oJ*tCutw6Gxg4sjy1rup@#D#R-OE@o7k9fc>FRQW#?ZR4gKV5@7B~DjO1I<y}h^9u3>ZAwt1E_EJK16<;DaWrEBz=oOR<fL|c=%3r9DL?A(2Rwbi^9Y(^i@>^qCcuc&}AazmHqa1mlJTleAj3)tBX(Oj%yl05@yhyF5A|lNb6)I{kMl7NN(l8JW1phyfXe|htp#+{`3?)BJ1Qm>}z!SX=GiD%M0sjVXT?%8X&kVWz0W4==AbZ-zNPSm@FvpAltM?FaG3Ecv5&&7)yu|AH+7arVPz3<!5n%vOS}A#v5eGyn@i?HjOja666=aOUu&rXJA*R<5MH_~dv$!>Q0I;}(+wBVU3K2*u46ptI9_<eG-X!35sgOgatY7wr;uqp?!H@B`6fv+0SRg#%ez8vmV`|q%)(&JA_^nhRMsh@i->#&lhZmIzqzo?tzCPIAo)(M|M8+)AU~b1!A!Sh!c{p(Mkqi$0GJ^y@;AKE;57Z|6nn~G_+yi7g;#WWxb2H2?6cDkFdZJB%odqc%o<D!_;e{QBxtcG_Mo<^9{)o?o<dVp0A%mdgNrZLSUAky0pg>-B`8NuAxTk2z@NeMPpp3=;#NV;z9V%OyHV7^PSq)|h*$z?6gTm(DM8qHkCzejA8FV<w0D$A<_X@_5zi5PlJ8nxy0+%~YCGSQHD*({~=phR68Mg)6#r@AT*tliGlKden1Dp;l5-?0lr<tr7dKdaj1e#ZptCDCRlo3#vl7EAGdQ6!l3MBj+0KJ~QG<6tUQY$0FPXqX^#4b^!xVS`b2{wzqfd-;dhGOmtI|WXI1(K%)rg$JcF@lS5(U1+n4?qG5W7cwdCOHUY9B~Oug`tqnJVMi0=Nh?xS`Y&jXHH+T%K+Vl#^4Ewi3X|~J~SXp%p8TAMwB)pp&_$i==(yh1m1Z92Di}D6Ri)f2H1GkF5XuJ3Jc_im`->EydHX>c<UL3WJnbj74$b$<Wp;^ih$DmeM;^MO2`%NtJnaBXlFA|GFo`$D^mkz>0ucdNac@QJa0<JP}PKuL3nl$PZh&cDNajUfBDWlt5o>Fvjf^MNg^n9Ap4`B3(<PfaR{a?x=g~N+%=&iRuLhrSqij6m-?$2#&7X&WTUBj?{ayS_DlY)QRVMoOc4imv2f`^M~<XuBpE=8I~a48M^$<ZjU-*>#?Rc*O^ISy2tmQ1o0SchlHoOHNS(D}ES~pBEi(8f1irBBP2o&%&7Q!Cq3io{7x?Nbg3)Z|R}Mayn2e_ftNMhX{R(A)1^+|iYZDJVezNbB)AZcT78-?}_mk6FZImVqA@tk?z(Oa93SQ1pcXxJq5OHG{20E=f?2FQT=LJ+{ebon75>9&cOXiuGr>X!0=gF-%|36bzgT9!&9+br^lWW@3b}2wY*WtRXC8>G12s;Yl_RX{aA2QjS%Ub#cqf=WQGm>|Y_g2{@ow&{w>%@cwgx`}#qsFI~$LIB)g1loxU+(oCf<+ANxy5TGZy_e#T%<ajr}Eeb`2yhP>JSYWXUmJwJ-raV5^RFs-d@tmBnxX?yKs$uGiOhTUk3=oz*<x$fCCgoe<atz+u6773j*>l&Wq$1ewlv%zQ3PNstARemkJnp-k|HZehKyZhcq|P1H8^z7*7dS?SCyV{XVbKr|<5DxBox7-ekFvB@5GAC!PY@+*))Yi<p7d3QQtNT#lC@!C@B@$S9Hk3qvN!C+NK%KqiyS+O(FIy}MgIl)nEQ4<NwIF00C-y9a<6JlxOlpZ{<9wOlIFo~4`Afq+<9-@kec=EigriB9$XI>!0)Q+0ImO(_~9+@TMk6y8_a|D@Q$>X0>vPMu(~S%@yh-aEGxzU(7w-|$eDxOX5KHrJeVJ7EmvF;RAsCG1Jm(mJz9a*dicvsvaz*Pj344Fv2pf&wcb%GjWG<6`a^i*wYp3rp4^_ikhGL368^<@wCu0g3Et?ai_M)SSG+Od~}^q~5LD56xp3KqDY5k{DM9(Q1|>iL<Hk0vIWf)Qh3oy5`7~EOpxBMEvpj)PoIK_kTVP{BG&Itk|VV>wkXS1uUEc$*1>~#r2~uqZh)9g(9M5p}S%1ueGO9_YCFpm@T9A!WoED)hzQ!1K>GM8djr8&xKI2SatH?XchoA@iA%&)cBdFZMe6*yeT-42>zqv3i5vP9ieA=8X4a-Hd(Xfzx6aEho()u9ond`%~MbNcfBVwP{*gpkDuC;X*rmvqu!?+aez~%g&rjF+K!5abdht#dMUUkwki%|mcD+``zsANwr&(gYsW;splSy<DIOmBUL_toP$bTF4a{$`U29}H4~hGx30s=K+Ls$yH^-7q%L-EDD2f!1cS0^G^+Lu3-f0zIvPIZBTEjVm%)#%PmnpTHx<Z9AE)`5})ve&IWnYv^$+n{ue)u{^FmCnBaL$@`eXg$buj=T^$}@Y4fb#yCMiYrv1xeb8(K25>Dp;fnVf({lBG!#x15yc|Ks~C3eK<1$?3O*C#d@o<+O-F~e*7Z8UE#mSwW?#Pm%^raT5?)+S{@6_w56)k$9KKB#|zLhTIYX60f(6=xBa_8ai=E+g7eWQ8y&2tAM1xDxv3|;zkuO5=loPLiJhs{)TWtF=8o~>ONbq%@5*3Nz=y@uQJFV=g3Na7jZa`m*P(UI%g*Mw{Y=4)9i#*$_ibSh!x38F9*F))&?!~2Y_Bv#fU3rVoErv02<;-3iwE1<94F<WrD+WnGnz=ywA<Kz(;-3QHM#)s3e>k3ag@#8(D_-T5HI~&L9C<gAng7q9#OCoWu=d-b7H{6;2jzldKK+l3%RDkx=rtWG<#hW5o5FQ8}goSrg#y3TY}TXW{)+$wV&iL>KFQ>)}_Y~$G(*)TZNX?YFUJiq3=%BwO;I^QSqE~?fRj^tbkJhi%YbO^Hw~U;bPU33tQxbEMRMMx@&++Fz88zSVRy7;j5}Iax%>GEgDbJZKd{jwiao3%6@hb-G_(VQ#tncd?O6P!l9^cE<vl98Vw5Kaped=z<r4<yGm_sa|M9nA;w5i*qlXS=9^7j)XECf!W+56Rin_O`VP2g4(3&egt*F0P-TX>R&bB@7008yc3wNx?cq63jU$P^k(UMH_FD5e%U*-NmmxXnk|3ZJboKoZFfiMAe$$Gp)N2c+#r0a&5ti(|aGJXJ#=Tk&1j}s4pjhNgR{TEQCgg?KA|F*b1d_sd_AIT0V!AYPolslz<TaE%B-%yu|9I-Mz~HJNMAy8?kZT6OJyngOPE?`qTn4qVLg~v_0smxcz)EOzg7e=LkwiTwaQ&oOXgXp1LfQ5LT9_$E+zTUR0osPPHP*am3+Ce9=q%szuVKp6g%X-Ojf;bL>IRXVQzgM$BoCBEoLgF;r5S+)5eg_fDnx``w7Shv(ag8Dv7?L#%jxSJ`rT0|dj5oQBo$fZxzwCHO_~mS0@n_HiMzBaFD!-z-3#NG`cJvNuYxcWzG&-~*idm&K^DzQi-h#H!SP%W^e~%6HICiBUx+uhjq2qyhVBz@zs0fVFIRr+V9S+D&;&7@8AX7NY$czF)JQgpK0`n4Nnex3qJVT$HKY#KBW2_aC$0wMF9lRq`+cUJZ9bc>XB$SRtvq5?u&%Ml=?Nw3{>&bxk?A9Zv;lz_GgXR#v6Kq=U)7X~x2j7NgLLf%D64xg*)QptT9uS8V+L8U!I8j2O;d`E@f8R<5!Pr^gsi|rDyc|2^uwV&$~sba6ihya?&VC<b0SfRoeZVXx-l}z-RB_qD=j~|YS%N&62f<}vR3ogt>iR6Z#@yPtzNU+w}w=x?CosZk0-`8f`yIZ0825k4<lFefr~jZyz;T#bu>1_`KwC=m2&nDk4qxdZX6;gzODJ|v{1avluMky+J<>_Ts?V7+1L81HlX>dXT^f-oBWjdE1EOEmCq9q4+<3+foV+zMxSZ;{VjV9=`BK=)--TO^YBw19Z{mG(ou7PR9&!?qIb4i?VxnN@9ahgI{|^nxIgEnid_cuN1~NcdiK4l`szZ3okEC)%%3@LSM2E$*@YlmVk@lbn%8BqZG!v?O;JfaokG3}*+i@Yb^@D(W#dLOBdHCfQ&sx>3+7kBA>Muco3*91tpuF^P_>kHRZ4Di3137?A+stRH^yDj%Ti900(5=&BJo89VZw37k<SST4p?*nC9yj%mZGAM6-)JByk3Nh`tnx82-fF%2Z=4PXwN>GE8B#H9x0VM7dnOD&S&i~6=2D>u<_9gJDF#sZI-L=;!#o*ln^9)#n;?K&+=HmNIKG%Nb4+DVThJ*zFMw7Np$l*Y1Xc|DLIv%XChPyOSel2>$=bf+d)i|2GNqeF6)-?01fG&UTMftPykPr&-bF=B&-Hk&bp+8qdHe>&7srv(%rVMd>(<hg20a?9v5NmLwjLs$@@R}!29Y^dc<voyyovl3fq(`IoBe;DK!F&r%Ew)Z&G)ujfz#_&6P;J<H?G4Y}ajC2hZ^(+HPS!Q!**ZsQS!q`a5^Hx<%FRivEyIi|v@T#BTqci`zZYo#a_QIogXKA~Ubh&9>~3AQ$^c-$tIa4J$CN7gcSk;Mppy-A5g=-*}ZfQ~Lnx(|34C$Nw}mAyES(>IGkj_x?@0IL=%qaD;b_y%^GNm_UeHvjXg_t+3Q0`nTgCq>oHXI3TR<x_!aZOV8qQD#a*VGiCN*jM4kHP_2=Jf9#uPf+_#REg;sKddIf_5zRXO6-z4v{B<!T>)Z4LF1TVW9qcf{I6Koyh%6?C{c;RlSKOl^;OGFlWYZ={$}VTNP)oLux?>4mzJ3k0Ch(q2o8fel3{rEg6&q{6o-~Ug>BsE4UqNA<+*Gr;LOZOyaO0x4TfH#2qsjuS@$3BgYjs&&e06wN#}6~br=BQkLR+YqlGba}$P6`71cMr;PNE)yVv*s|gxj``d1|-3(+}UaD?22+T&N*NJ|bV{JN7JJvya^<hzRo~&0^1XwbgX;m)ClE7lPSdp9&?fp2afT;els<+V{VC$!1evkVO`IDC{Ul-z!Vavi->Z{@)`<rn}Ie9z^CryMPTNVsAf_nY*;zv^_r$=9W)I3dVATZJUa^_w5sT)pPyaYP6LlKu71(7s)Sm?Tk=a%A<$bd|6aHCYgQkN&5)cGLqQ#8C>k8)O1!G>{~ml7XvpTV3euS51~HnmX>C}CSo@8z!Pc?iB|?Lewkv9wNOk}WA1vyBxbsO?^zOK62U_7Ug18e+jHk?p9M+j?%9EFB^aZBrT^SU-3t4vZB;aE29i;&J`lwyFwr98Q`B;i*QCp97CnETx)ZeLjU9X9U)3`{{-h~u2Pw44L1W3glM#~rMAIk*b|s-vDV(<K;Qau;k8RrK@T_jJ(L8*E>^AL0*mNA}+^{7x=gXokZ9`pvcbPH|&s%ve#YX;NHvP0=zZS3Ap$NO6117&wzAY|VDwnH~+T+B7rxw-XAzOwCqQle8*p*>~>UDv21p@M5T77CaD4n~2E|w@+$8KU5^{~zSbP-N!*_q-2Jca;o*N%D?3fFg+)Jej+*3Gu`J9PHc&gf;g7?Uijoz+Y1<*wb9eTSDsmGn)gJv-aEd7t6ko@TN4oz9DxWj3`gYG;GjA2`mqT}l%dW5c_l7v*${o(pI5A;f5NjX>FnD@202>>3ix`&H1#jf$k^N1HHTBn>9t1HrBDh+DB&Hf_hTf%#M=Xi?$!rz*9#5l2P$kO#2Sd8=9>kXF!bT~0Hx>;L$z?zKKP2N_#l75hf1zmWC6vsm_o)nBY7FCUo=$lq}Wc|t02O(STeXXzCsgk`NwO^V9N2qiQ#JuaL+cgjJOYYwi7u&xC-6`7f}-8Z&pD>Xx(_2jSi{0mnfVC0mY+Q2RqpIf}YtQDAs?@O(}{~x(7+r@JinD+O7w>?3x`BG}2$LlNv2_2cv-G!RrflwUGB`Yt(QhsgQz41OzD1?y1>aj($X#_khj=P?T?TI7Ee|bSu(+4d~Ih9b1erz4fKif5CAwB45h~WK>___@VJ-k#JA|h@urkGZ#x=)EtqitsjtrG>YhvW>=tw?cg$OUuf*E5p37N)kELNc8)NAbReDg6ZWBcj>R7&b2j=4e!7peH^V(VdUCLua76g{qdG06XG(5j<Pj9xnpEWritVFXH*m)Jp52mzdJj0GP_6SqGE0K!G-ms#Co;p_aR?SdThnO%OE)I<sdTYt?dOMe&e0+O)@OLEiaYtH50^o)T$&v)Jj~!NjE?+sHFWjXh`EgdZXMcBT_ut!5FEvJKo!IbdlH+v;MAv+{21_n^qDI0yyL;_(w78~_<A=H=FaK?F_E?1?6=Wg9QpBq@*bD#gP50C@nz0~ud8nF1yf;siJr$OMTFQgO)%irxysKtyqcqre~q6hw6?-w7@cN0cHM34xIDhir}W{Fz%E#cPNYwP#0BC;^VFd1`_^Y*48+C0*~kHJ^TWwh52IM8emplecVedg0;&U2p$dZsnU6Pev-J#ILJ^1dB)EQlYtI<`n}+$Et8l6;wmym*@3G>gixHua$i=`-adES%oP*+MPf|k)^L(|8c#M*%6~C@E5Q&mFt?wGY7w`z{m2ru3h3-X?9?j(sC|w*c=!_(63Ax1@Q;jm+P;iuk6&X65XDHJ*EQ<ze_Z3g0=*;nElW>kLMe3Fhs)Fjj`mC>+FBmt>M5S!c9Xp(lbEchgt(|2_y;-aI&sV-NII)Qkt5*h{_RI>>&w(r05T6+IT5qPi+{+Zk=zgtELFCZdqxJT=#k(9-&M4zinRx_k8`$A0GHJe)8K0pO8E}m;del9CD#HxB)^3*A`m)B3W8Ozt;!f$}Db#1o`NJ89rWjZPcB7H#A^kH<EP2z$xc&ldsW`7;flWdH$KiMz0SemWPhKZocg3ptdD_x9Q1zygnNHN}&UgRFO9!J>KhM65)Be6YWu+Sr|pi#I9|VAQ8aLadP@SQB7T+K$ZoswU<fNH|+pX_zdM3vbF#=Z2EDUQbZ@DVWy7DLG2c2PJ&K@Z$@ser;#>%?AUN5MDDInCP*!c6^qsTT8a~a-mNa;w(HaV-^^0*ah2<{LS_J{7iW6rMBda)8hbQfe0C`5fwQw3GA6o7vC=>S1^d5s`?q2LHtpY*{oA&GJN9qa{_WYnefu}Ee`EVMv42zhH?x0vWM^=ii)GLpR`|!!iV%?%hWm@6om3r7b=Bgwx->x(64v#m_iP!TWaxO;<qi`R&?8;?=pYCX)$7(mFaz|U1aoM8HxhL;>{@EUUi{r@cZ;T}TPQxK_Hhxh1lgsw(G&YCYv*K&dL)DFo5k6y05aCN$)?+!#v^wPb=Y+;fJ|65jQ5<{%%W^yPnnfe<t$((005xaM=XbEAE-GBfTePd-6|GB)+ey8k$ev-$<VQcE0s(MF%a&hpW^wMz87R%gZQG##q8WJ&PPUXM>fk&{Nnn=_=Y>8yQBS=v!(a#D_rIT%G|zM5JR(`!pj<2>jF;xVTnpv??T;&?p!ISX>(%F?!r}#PeTC}`AxYp!tqRm06l{BeeXMfbQ=P<gW)bCJ3-oRaX^Wlu_s<E>vqE6mYwq?Fs1eOY&E3=t~KcG29r@iBn^_YT^b25QWEA&(F=9`a6GuYg#3F$Y5w>BMz9h1WBH4J!&Kc6Q?(s&yVYnl?J|>_VDZ){8-_6=iv8Kd+yoS6nUxZnM_UMN+WK~Oesgq(;Vh4?a(!`jZshQ)wz<9#?H+JUTaPbpMk3Pgi9+C7>PlB$BEyHcl_yRfzzTSI3U}PqiPO95nO)vp7o6^{Xut(JWG@!1n<J3exIDevWo87^nQCO8ke>yT-8PrTp}GsE5HHj$a0qoR?o=<sVxts<kV!NTc`<=~@$Pxa1)3oG)4pS1<%)pZnFN|zz~jaAaV_OZ*JSERUj%$BU!}<aUYAmI{vMr-oVQNN7}`=c@{UYYKy={bZmPy3TX^A#%7j|EzPiE=K+BA1UPFf3wN`bpn#kS1zII~n#5T&w6}GxnOu?E$G)<*B3b0St3svZu&q#XuI(8a9E`T4WNWkl?1PYWvin<${3-DLe%R!ilg&Ce;1Rvo7fm@ld8M|;(f{pBZZB93Xkt!168+)zW(*)o<$rcg<w~a5+#usCYr;bVLTMO|^&{XU{u}&g4JQdUxO>GwBHOa|}iM^x7mfQ-)G<EzZQgKZKIXi24&3sXw6_F|k1MA3j*PDHBl2o$E*AZ)XSCtjw)h2HQkH5IGg~0~_nh;n~i3KYeF(-_|rg)?q%voejKwq<80k#o`FuB8s`vvk0%c?7*#<XjMzy{Sm#R|j{0Xz^3!Ayp^mCCjjPa8!jsK1b}1G5Wd7gY%|1-L+-GQ=t|9L3<L;lKuD8x?2&t3rHJuTt;Rct{??3nwj$(pXVXw}}wKE1Y%1*Uz2B4>iB8(!O@1fz2!f(8r#V@&yi1?5g?Z?^3UBkLkmB20-q@DNb92guofVO;@hTn$CrFY2a5}XP`{Y$lAbh_oiBKgiIuU2Q7754Mz+Jdj!-ElTPRPK)kTPIZ_!wEkNb^8K08S6EO>lP~D-%BM}+MwfJW8wQ5xbxKf+=%aamBR6LVfpaVy-R=u+KmkFJPE+eEfYL0DI6BDavgiT2}sBmb-!W5}q*t^GMix&k&73^8Q<WOV)HoG{4^8$@^;w8@bAmJ;&;qZN!zAd3G>q(v*6$PQWcerMI9mej^F6>LV`FYkanE{Lng>9A3rPK)Y#BtWu@P|mz$n9iG#?L~Qg(}(Wm)9Ij7G#CoC#DFVGpp%?98gXO#5Si$s4iN^EElO4WMS)qBj<ge<pnWzA0WH6U4K}n-YnPM<hATdfY6#=t`_tb8%=Giv)owKeknRO^LLh0bw;Qy^;{?ISWl-MYD%mM?0S;|*dmb=`+%h-N+tPloLl#E<mouR*xGXk_O`r{^JtrjCtK^KS`e}Xkl$WZ3{3Q<{LX0vbdN9Whd~Ok%Y-7TDBzb2lCw?=R&9Sxr%FbRM~4m*Zfy<<c^4QpUd1fij{C*X1Czrlx5HW(3iVi)SZnMcav!_UiKbZyjJ)qe6dGDKthYc-7>s(WX2V-%%K$qRbTyexfrrd#nmYB+vS>m`?h>nJ6SHr90{V=AD+LE?iF09Lj4#IgY0v5z$~f1{p*YUYPdS}J#N;$GR$`wz-F_GrNSnon`O;5A7kA2_vX_up3Xg}MMlFYZ;5AZs9_l|Ct9DkeftrwHPkqz=^?}-~28GTM|3TLCKN5Xx?%DHQzOS?YRZ*8LwO3$O2nFx;y;+{HpUQXfY>Q*Q18Q4<=Uy3%{S#}Nh)cq8yBGwpF3EOe!v|OpbddWcY6ho{U@N7=v>9x1a>-sX7E<wqV3(_93Gpr}vdtlOYlQT{l@Fg(WDj>?&))M@;3mRID4NxouM3?{(NoZHH0;8Zm2ylE=7g|YO~h-VtdJHq)(T}#btyuyEfYcl$AFv$nSMN#xT$J7oII*&I`B`zRe*&;mW6y5Y^#(bps;{}(w8$sWG0Itt|Na+&PL!1;!s%=bS8V3RBlt%Mv2WH;4rBys-yJ%?8|~(ZBDZ~aNSath;F&pQlJj{-|3eUEI|xv*P5knXr-4{Z!aFYzIZLSV_~J-A}F+Q`IHYwY;%vqrpf~w%m6ijQ$b7&F}WQFU;T5dM^E)8Rd1!?fZ-?s&NX4p3rhq%rWVjLlCkB`x`z4b7%bC@et9Rb>_nH;RGd#D1SvpnF#ZIK>rz1gtAv<e6Gl0v9Z*LK`<lp72o!)jNy*n#Lief=!lPt^WE*Rh&hJz0FoGDRK_fTUrmt|_w%b$M{~ABDIX>mlzXCnC5eP@6<1R(Gla+RU(2wP(;&i0}tpOakG$c0DBEeDLnJWd>b^I?|*KkhCgHoJ-%*<wMs5(9jDGNl}<Qo}UUUsUK{weu@Cj&OtIqOfyeZM}w9^r+l1oP7n`LRd9sxtwgP)+|ddJc9$NOv|Quvm6xKRpA&?6(*5XC9K(jjlJJpLf}MeTR8-`%uCxYJT{dx+kX4>lw^OX(Yr3R46>I*P1Yk@1L-IQ!U4WdSx3%Z$e9S&6kBuwcH>C*w=bGT?iCe$W{&s>Z)U9z}L;oL0-PA-WRW2?};(*n#GrgsVJDVa;?KL=n8DmdU4!krXZ_0H&l-)`<2OcsP9q9Gq{KAl~RM2UXil3aLTE53Sq`~6W(Vc{LHkyJ9M}%zwW0Y9;qthQGEyiIWN7lEhvCGm5DSAP?xVvst!1H+)%$_Jn2|*vS$Nbb6uIINp(^kJKUvSnf!6MqwE!&`Hqx<v&y8#;^mqTyjYXk_|efU5K+*&zdjTLHeN^t?IiZ_*;9o7FwOb0>hT<Np4>Wd=M~5VR(q;MIqpCqW3MwP^g$4y>r-Yh`8ulZgv+qoCtojgyvp(vPh>Ht>+0(^N*sChN3SwzFfSz$&R-U!fU6%7X5y6RC~GQmM`5|d5EPoUXko&i2Se8gW(k-Kju4J0*>0@R3Z6^`$V4P6rPDDdg^v!NjZf(gBKEu!>fzhC7*x)#EgBf~|8`>b_WWBq$dtHtMbnCib9H3FL1HQs=;3P;qjv?Z%sK`xOF^1Vt*g5WyK7YQ^5YVr{zc}}PMf681SM#H0KeGLkd{{_$ZBouVpe534$GB-++%LU0s4$v4}zp7G5QAGd^IlO(^`2;FLCLp_rychJe=V^k`Jf*BSO8NPPnu)qdI_F$qA1OLjrvpaS5sK1}q*Fi*^7}{p$GQYxTZ*{?$ZJu_fszP)$9a;N|3!C&NRoK>@j=0a~M;J#8xbK>+IdmKO$hp4*Rj212t6X<mOv&*eHio3_oo;dxEc%>?JfNJ0BjB6z#vi&&BBze1vOeE$8)C0az?+^BfK?arh;8<GgNj^FAaP<U&{UtNpGgxYj9?m{G-%(ZSpA*;Tpcu{3?xTW);q<&8~_7FwdeNrA*E_bU7u1rR*3kahEk#H;uItm*;<X#(krA7mf5H+RUOlv%F9o0AybrQC^`p}!%$%m46(!jpLR-Z45ltHA4JNkC)qA`7iY$u~anE^wNhMpzjw0{mR20jP$yhq={lz;_-w~w&6e~8<fR0`2<%$T+}wi*?d{D_P0lXG-2>`oxGRrk(s_PuRs4qE%qp-V`2Qg2^YhhHfTUaWGV!Z1+6ap8n;(t6f$>&zv(K6IZwv9YJ2;nmrIr3am%s`Ldvy@Hti0PbLYk_eoRo?HvX3Xc#CNx%}p(3u_<F;!c(z;ZSt{gm_rF~(A{a_!`R#L2)oO5@1g2B~GH_6;}x<l1I*$0x(d$^PJ)s;-`BQzs)k^Nu3V{B1J1)jt(+uaY`5O%AH;HFh!ZIo!6tFU6~hkQEJPtb*09(x`c?sX7`Lx=1cqgwtFvdP_1*sqjDEty|=;T^f2^i5CN}XosXDfvmmI<*Ok%#in;ixzL5zp$M>Vz9JclA`UU}pqgzTy|x71p3gu}N;M+?yO?KD&ziq3%|RI^vEehPy6o7&LobVCZ4?=*P6@S`b5Y54n|gKx`Uz>Xr9pRN&57xu^V0-HSw~vx<ou1kFt~e-scty)&1HY}rMFTHKN+DIen8Z$r%eB3bk7?>Tv9g9#2oI9cC!-`!bw#bF+nTmljL<nE(HBomKf?Nu{k-tb&fpF<+LzQ+p0bkEs)jFwM^}WL(fi%ReGvKCO>g@At70jzaaihgcSP{Ns7t@iJnc;A{8ujLi*u2Z16<VCg+E`d6cSCI!p`g)cx~;i9ewOsKZBkDB{D>-!8#JU7`@qv~OJzm<e`%67sts{j9~)q8^CEsaoN!xR8LQq=Ndgk60{Sz#Ti3hVF)?3Y1QzV?0LX<(M1(-DvWZF|153M!US>xI{8*E<BrHjHZ)I543TgE?=U;JO#)-8E?s0vCtn4aX{@~TO$F21*u5{Ds3_zR)0u9A;B403SLpoyc7(wXTroBaO|&){yf_hmpFl|zA&V^eq#n`3fJ|q^K;WW#@3!Hu{arz3tvx{MhYK(2=$u#DvagC{>0_xTCP+)y9ypZbRP5!?DfEppMVuddM?!(P2%G>0WVO+eXW64qhAP~^uE}cmj$>a{}k!l1Onf+X~}8xh*?v(bxlphtAbieMg^Fu%)5TkfDkQBFO2;b$N_Q_Co~f0M@!m!i6kO9>B+&F<q-P7KDD(>&O`c@Ow{D|#FW<&$qI6HP+T;uJF{QX2Z<@PH1}_F7j1wxsH5=sB$9teEDm5|Q>{RrNd?b@g`!}HYs$o<O}V_Nr)ASdslo=Zb|}_0A(Ztj(4mNei1$Kio-8tt36oLQ0iugt&vqE{>S8{gM2;r<1r{Y$sW51#f%OY%hj%SMAI_MJ7!v?dHTH&$6>|J2@!uC|JE!C&A5tnzLiZTa0EOg3d6a@4+05jzh^YA?h4uer#|)kXut7Hh!pLMA4#83!J2)XOdi(_=!cF*^VpnL8iR38UsPV;?m|7@Y^$EB68$J$-(ri>zq3HL(mSRo3I2^(xwpPI)-?BrWsUATDUSbBcUWA7)M~KNl+Rd6fB}Qt0zj-lVrp8)gPZn*nV4HRaa!PG`AZv&5clzECL~|u?&I!kf+gkV00cM1y5v^%R<eg_<Z-s9Ye3)$uDj)ksQhk|pEcL+`XPrnjGgZ8t8R)X1y3>jDOBS%UJ7;ue<w7#(tzVEmP~;auqDx;qgEn)qCGOmXwDe?Y7~bCNV)cZaIi$p4M{2h3{o=yk4G&~}A0o6Z@kr+|CK@RrwJ)OXA~Yx|1M!lne6%=r_eiCDobS9RfXC)24?2_Kg~1crH{eHb?(jF{P$p4^-3T+6xYDSgG299f!97tSkxK;w2J2W?eAL9!;3PqOi8&Z&NV<}bf|ZN}AJk>&|4MRMEKU^pb``zc6XhB%8mU!rY&8gsk$`PULt1zfjv)2`#}@oZi2Jt0OfKLH6rpXQ<uK)Ol=+u>Pn-&B4xlE2Af8YrCHX+1nxM~!*x^r+@FO146@G{t)sDDboQYIxp<NN&h=+@3*a79iZU9G>U~B-9IDZIv`tsZK>yT&>mqYQ6EiF}Itj&A3Cq5}QIoPQ%9i(6jHEJ4(u}gsAj`)T#qF_r^f;AQpFcUKnTNYG5O)9_pu!14f(*>25r~*Gxi3U;NsVW5bM4<wz0GJ_=9ypwU8}wmBQl3<|1#vefbeA*5*=URNC{76q6T_fpos@P8@jIwOOc*8q5xuQL?bKEZ2HrPZ8f;SNSSTlAG!cWAro~#hJuZd6LoBP=)S?Wk%EBU<Wfv5HAg)Hgp!<O@#xq2X-A<Oq^-9=Z5iOdmv=*^N{=`xk30R$Ji<j6^BK$R{mUOj*Fg-n!t=FDCavazXQhVoqY(dVp5oq&^7p_bN85Aq0cEDws^Bex!$^=oVmmSn}U82KG5$bd%*+wJ_XqmUR@g&PQc6vS#;`{<POt37zNH`t<F@LY%hG2a#3Z8}1ySx=56`cSCC!{pXZPO${1*@StRT0^<EW<?X%7WyZtxPGG!S}Z3ioSHF4S<ov!SbKBwZ6PkjlO##Mgioc)I+toVpmK%KhAjX+0iXB;b~7;bJNrtej{LjLl0O>P%zmn?q<ic<Gra8is-nStS7#ufC-+6J=gQ*b-8oeI$3KxY`96$h`3ZzlQ#V9A-f_3Epo?(eXl^eJ6y(^jZUUJRrCm*Sqs@aQYBJ{be=XJ0dvr8dN*|xuTCnj=z*{zq`Zt3qG&Iyor<!9b{_D`RuQN6G$(l0P%WXg!utWvp(D~UUYm~9u>&PY?1*Pi5kqWRH@N{5m=?Jvgk^1S+i^t|e-v7jvno;a7D8J)8%o;p&rnTOzAsWn_Wlr%hWpOiMN+Qk*Qf{Z$x3ZS{*51QQIL9V7`zTm^HlLDAKD5Z0+dl6xaco|Tv<;MdDqC3*ua3!b^Qv-=|2_Ey=>nDMA2J7pntarn<4`{`?+ncs$4MN&xoM8l1^sVVp_9N$BtY^Uc0~NjglNKB@E5bTLjpdTvPAC@OD;ed!!WSit>YH*)E$2UJY4(GG1xX1$K$BK0E%&=_Sb~So)^L&`zC8%kIQ))h7+x*RtVxQ8HC}%)mSQsh#s`Eq$fBoI2=?BG>zrgDciq%XtO7Ew#n7>JQOTC10z9uU<?C8(jwy34uW<J~C-`wm|k@fOu3=DMckaGtOi!!yLO(ktzg*tTOpf5(i&h;{Z6643`|M(!5<bWH`Hga_*Q2NPi*Qn&h`*w`F)ZImnLu%>$(kH4nWq3bn>m&6ByWC9$4=9{nbSyYyh9P9<X5RLwHWMcbNTq3Np;yZ8Wp2$d>!G{tVX?_%_{mWvBEV*99=hdm$+%*NsddA!&poBc9E$Bq(Kzq@B6^P1ILdvFFmBV8(f&a<1^`nu#7rs_^7^aosdDks^%5#kIY*MnJM9n@a2*vdC`>H)2WNrqeu=qbTbxJyw<SVd$A*2Re$Q5$9OLO)Pj5I1aOAJba}>)L;Ghs|aL5-pxL>u}m`bL^7TyQbpWnYgRg3|))p#mm}S4ezmvuPsYliNUX@_g{z1EQ7NMdQpD%*?j53hmcry(w=v@FNe%Vr)WR<D{8+k5M5T(fEBaD&61W~ezEqa@(*abr7e9@YX(mdAR$fLHd2Y?PDFL{qAH>iWIgUdw%gL!N-tNCSt1VG(Cx~8jte5|xZc`!5ND9YQ&EY8+<nrp(JRkdMhY^~Oy&d_7IOZi|EeBapUAsM_8_yLtA%S^V1Ut{MjOotR+v4x{`rHs-9k~71xQjQ1Hfw*H9k8}1lw4bYaw#s{`RJ!wVg>a<>|!Fe)yz+D^Dsn=BCA_IIr~WaMrdIp~6=(-8$wX1rYet5FG0gIeCJ@ET=ky7ZohJ5v7m36h>6XX6MZK-lYWKjRGnLeU`pyrX@1iIczQJ$x2nfgbeLVvT=~&O|%lgQTXyj7Q50@`MeOJm&uX8$~X%$TlzYY=R`*Ox2K1J{}+hy8@3uQ(qbbeKCPQVWYfYD%{|^(%~UVFB#t5+x!Nn0UE<V;M^epow39&Ayejp(1dR&_#Mx$GlOUClN3{Jwc?%b%bR#K-^!haMANmdNnSXpxSPm#&k(+!;)x9d%Im>2b9f@Kmm^IYn=@u3`m3SL!J#G{EWgRBju;8HTwvH_GfaGn+9Hv<k4Ub!Xgv*vHX<gtK>eFJNoU;9+ya_1BP;d8(<H|ZXO<Req+d~x9@As0VOto`cf53B;oP@?+H;j3G>|VQBoP&%%@#BFO3O&@|?%G|Mz4IE%OsB))SH>_<8VHG~tY3W3V=-@#K`TzJfc7Ruha091B^8s<rK)ybr@>3~@%R5bE9ye~(rwhXwzQQ8!@TJslf+_gnwU_!2zGR7>ngj3O6w-F3QO<~;^Mu~S#sUlsokGd7Id{$=R}knn-vfdrAw+xBj?UT6<;k(xcI7mO-#E?>_vjI#zoJA@A#}adOcP?%gq@RNLL1!I=!$B%u6_E!)Ya%S?dYxn?`>{^=Ib2p1*ChZRw-EEGcTlksZVxv?ctXB3_W@#=-jxUZ_N7BlXL@a7;)~l_TNCU)`|rr&2g3nByC&E4XA5TOn5pt-OSdz)Qzk-tE}cR%BNvcC}yKHo_kogxpkyo^Hzzw{T$Li>#IGvLC2oPu&k99AOf7to1yTLIp)44QsA^7i{W>f5<IxWgy)c#GE#Ua9`fEh$dEE_~>CJv3NJLVqjy`5@-SROL!ww7L`HAfV6DQ{xO%fCb<FoTN@?$d?HHL40}4_1J<;FU|+s;{?nW&D)AMg%ilcePgID;NA5yljkc}09|oLe$`i9khl8*jg*Zyn#R@}FD`~Rgpx+3p071vQf*l@&TodFl;JPW~8f^iC0rG2ReY}|b5>$%~U}BT!P-PA<tEm@yo@9&PNsjfkLZET^Trd%~8saloZO#O6k9@+C2#|op4fz(uP{CA6gdC?37;+ogLE;U->Iqe$Or?I4^|q*&?nCj>^B3U_5fbM!G8jMg2ksQ8MMy?8Es$9p0l6FaYDpB*m6v^EDFfS2=nH<m*d`U6lljAQ8Fx(Bt|M!14x}{M0Lu2vG^g*?HRtdJk<^e)36Zg}T7qGW<VMdG^5Dv2yDiU8%b(Fhfp8ZxYs=?H7$>qr!t9CdRG*)vWP4+5mNFYt>zoHy+XPH$uYzT3RP&kjl&(9G&0Y82+>?Xw`Vi?5n}vE!+++$2Gt&)N%(BlWy|#GD3^T&Lq%X~xVsi#9@;ra6jU@saXFHKEC|QY=>JaXu5^QxZ+L+8Y`Y0@J`qno$Xvuc!>fZqFK7JxU>8jt!{-`N$Tgx%F17E3xt8B`wnZG+<Lqp2$w2bsK)JH>W;RcP=u_r|}PFwe7DN`@20<_q3=Z6!w2-2ro_o-&t=YfI?+_L3+VSEd(fp4-(63QvG6LY_rJS`n(Y>#`kg|Dg4*j_bE->|>Z`<#ewQ1zXz{gMgX0?8?r^e@<^j{yB4O34C}*v$>H1*&r4xBy#ARXE&GTZ(>5Cu$ZA5j_iYT9NhUX|6wL5LAm~N~r;v$ce<G=33eim8;xfuN+`BwpAy01Nv-yF;vxT85=<PM9kRDZ$bbvj&5qBVeM>KyCmBIak$E*BTL3K#SC}@Qp!*_m?l%Te3rAe@txE(e}&k4A%a@zVUk{51z;>I+D&6;)<igSH-o`Mln$y6x*6<~FZF`ie6_9Gki)>FzZrZZ^Z~1_o-|cLK#A37paQ5VbinrkAxY8r@;4}tWAV8^t+ui?O`(@=2FJtiLuy37pPzf~zoFkgxvEkVdN!mE?{rXxl4U{!-3(3zQS1ocdjs}_w6zc@horu}V%9R)<QN$&A%z^sq^zq3#z&*0-Kx2ITlX7&F@N86)aCGWfL%FzdYn(ERjbDYfZt|he0&}_oltJmwF{NQNdpc9<#P)Bgo;kXgs5!V#{tcq9FWk@6z~;>!{MZL`&$SMWg4d>yw!G)l460@yabAK`74~NFBpo(1-U>l0`#_;M%?9vpZfM&Fe{eIVQLGycC&AWDM{v={Sv*Dc2CyOn|*=HQeJ|}4dA>pAcceLtMk(WSVvx_r;#h_OwWclV~1gI>xROgvA8X$i3xN_?AL(ANrY<j&?~c>0uHFjm-{2_syRA$=dY;-*p16FKvH(1`nRQ==&*2ShAM4p*6sT#9OiK!o&zqU*08S7JqkR1L_0{mbf%FKBwdm+>;VM6w44KXN7qTY9Kqv>7{J~@f@^AGEEqBof&K{F1D!pSlcA7K-le2mD8m4m0V6r78{n0ZG7LAvlapU@hJDQ>MmDInhKfaR42-!aGR>Reg<reMGjE2%QwetmCTDO)sjI-9%CCD-emG)yc<A5M3vJ8FX96Us{q1~U@P(d`XzI`_b}%{=(#NNyVFt+JXpo6|wMAl5Y<|unb!Bf$q`E5|qjFwgJXHOW5TWNzz5{8g%FTCsD=34k+#DT@yat7{I2wU{JR4Ii?-YJLb&aopo&GY3AtkG8lsf&R^ULwJ$k<M{VW+9lZ%2a*-t}TyR09aLrv*720q)0Ni?ruG@Folkz^Yvj?)%LMsPFw3X_>Hx-gv>gy~$*)Z+OwXQj2S2$rx%u5ykh>aO5@5M0#)Zeh(me+P#*l0m~dB7uiAn7Aqra&GVc6%k%SN2hO(CbzZD0)3!A!MDB`-DOM|B@raY}(LD1-Q{Qy<3riNkWV-hQI)j&6%>XvjtFGoj^-{IbK9RcC<6xzh$R%lhA6=fR0yX>y`<4DVI_Dpr<sn9j6%gDA^f9>HV4CGz_Us3@psPJ)+3C?!+g&~=>`!b2jOq9jQaBYy(aq?5mupM(A;>1l^tc&aoLnC|c1BmgMrzoZ03dBBQ*$%A3@}PnmRj?~L3<*b-n0#=<xi}7dd~g;j>>_c)9o>w^`!%^c(*p)H7zg*(WHIdr}1wr<E~zt(fHfR`L&e0DX#BX8}z8(BQLCKc&G0Z$YZK`aO#+~*cz83)d@DV>rv;g9f`^%tS2Pv&{|UG$VDRU@ADJ9L<qEW1y{xX)JSwsuEORlcrL9Y>cB5f3<`@Z8FUTmyc+Ughc?k5Y1XIiM^^_t`Ga$9E>q%=H-G-dP!ZSZ&GE5>q`^;AZcb}<Z%_4PoV0`!I{kzwjzs@>b2i$Br@g|R3pwB6Xk$i_(cx*IpWU3Ff3h*Dqv5&GJr=EpzG8|PmwNuZ{&l6n^`B~ty9#qdiu+;>vjfaomKCI)Vj>gsf#Rp4)x%4hpy1A|X^6?u+1dGI^X(0xpSC0jT0pepSDmazycHQKb;7OI4er=b7jI788;G-w!$#M7tBnu#2!ITgn~SlOOP&gzaUC!|5|!{2H~i+xCpX#r%FXrdh^iM6Y;4wh!V9Q#X3`Ma^8?O?qoeD=W?6)yGu4))q4DvZ5n)vI>Qa+`c7}yyFD~5KdZq79hE4(8(<7{_2ODWiQ1(TVV_kJKz3xbaj9trw$9iW=T~C@0H|9*^8Y9+4`IiL5*r|IF|0T*H9WXS`5~F3kp%6!UA1g~PLZUOZ&S%mp=8>S4re-=Xr^2Z<udDZI5YN}UMCW}o#t90(i;p0h*1hprj)+T&LdhTDQLrX<+>9^ts;O<@5U>lEOXO&#BE`A9*$t&Q<swMC;6@z547OB3Q`uK;NGCvO73>Rwlf(itW#uA$CKeA_!PF3_@!1F(dg&z~K+?+#7Lx+V!;TDvaZ|(3O8acZbL!Ulp@J{*c_|+@gBWa)yHsdPm-Z?ea)R*?y3$&__6>wpBmpw1mhEX^wIs03<Cr;Mg9xmaIud7b?zHXtt>w1h7!A3sVMn}Hg*K;hPNA}VBl(bI7MRrzsRSc0J6~yk&*UVRNz$CJ%ghNqLNY~%mj5*_tGd+-OiTS9k26yjpV9hN>VE)ewa05^(~uij%fI4(1M%xd-tm3Cn8|)dAd&pB_k|b(DO0tb=$7&m8(rZvc2Ez&#aHX6en?#SCuo2`NNeZxLwAnF873s%Ajb_vojv=z>(#9uI*=zt-==7?BM`QFV5cDv7Rf@Vb@C2Fa9d~t|Gx1{{wWY3*)AJ#_9jwz_0Y!64OMDWxfkjq*!bf5>HhOp+r3oLwAT!~s8rv^rp(^eFM-NBWDPb9>u*7%E;+u~f8o{TkBKvRdl||<^_!`m*wX1!n{nHlg^rkTo$6QxBGS68R@O1M%rAy`T~FdYOxYcx<1Fjj&|FwLP>|w!qdny%SQP%PJ&Zj&PTPoc$mu@6uN2W~i}*t)_5b}h$e@+$Qc`z;I>2gKsQO}onM0*$CGQH0SPZ_aFW5VFC1=4kW+%T99)`6+H7#LqH#H}lBP-Haq~(RAMfqu=tTreB32R#WQ859@nl^oWNwKJB$k@{)7ITxuhA(v-H+ZOyy0-j=;xw_IBGx1^HML(2Z}OYWyS$n#zM7P)!7{TuvzYsK?${Ud?COBsc`id2IM7sE1_YCfnq)G>@V|+dt2kMfLKeSzCJ>K2w5nUZoOEhuYGI>o=ovUlX4mxYHNkdz4+16q&N{REol6$4Bt*qMP-!6p>C4~$!=%!-yaR>yRa=%AN31a*kTTa#Qbo$%lRrI?b@?KpPc65ZCT~Due-%ag*Xr<1|G+%*`c<U&i8e_>I+kTV%oczDUzFHR|NbA&k^8}J@?Z3u#B0UVsw0;LlAvjKNlWNckq5=YuydJx0F`<EWF%2uuIGZ#*XIZw$xj9do7pSS*NQ<4C>T4U-EC1I(-oNcdt_?W3ZF&_QBBL_5JNK~EqlgH@!J|qIyhd`{T%&J)dU)<)-q}oJdL)0=y~~Srhb_aUPZAQD(>T^wibw)4;XXz`5#st(@*V8*~xREx~2+o)3!VpBs_a<yEbKXw!V`u!um4ACZIw;Ue8|OTi*5I8&b&C4M%TVv1pu<>YqF(g{8;2rt->Js`NZn4mxJXjGjZJ%V&<L;uQ6eI<@26Z3-^4GRB~!-%U_SS0h9f)(ntU-RR}&Gc;=|Q-=N|l*MCgH3X8~vtHe{V}nszO+(K+Llv_T^b%vX*k;!vP0%5x$cy-43&W3X=vCkXD)(=ard<Jn>$X_hXi$UkU~ylewxW9@M9oT>ZMvC{PQ6_n6Q_NCcdxCz8MpF>SA#*aqqVj_vw@X)E;0@SV($iAdA-=!H+#z1Yf$8^#>icq3V3K`y?4eo33UkOlCIy~uqDJ2hf@3ZD(!m~1ItXn;p*(0$658ri}ZwEP$JNG>oS6y1y2M~Hxir_yB=^g-WG8`d6f;I;<~qQR4xIQKh+wGqTBQ9TtG++GrhHs`4SMFLqBQ~9VAP+XPS{3Qas-licCeSb~ua8<ve-X)rD&9ZHCC#E|%N4FQBq%zxd$z>0MP=eeFK#SU$ZMZ#=Vg+R<Zr%s=>QfjEf=abxn@_gu?LZf*_{@o7JzuqlyMnb!_8hl95DmO6J%SUY-ZLykx#)Sg~rHOJRy+pmJdQ(51eym6Cz-cTQDV!dH_GXL^@F?Ndfr?2fK|AxYw>mQ;4PWvGHo_ndUKKDHzd!(b=mLaCLIDG+=3)6U$pP&Zj#cW)Aej0MvQ`w`rI|kbm<E686F{#1d(Lib$%L&W&$th}+&WU~fT7<D@x6k%!na8TaqJ8811L$^Z^d4uB`ZWZD0dj+~$K`G#a%17&{JsSC-vsS3SXGsz(b1fGHaL0OYT65rG`D%7xDju@jkndXM4jdR^tEYrX&lNjy{$P3axYW45VVbw$fjM&LNje|JAbhq)2@GHy0#TUROD*DeNo60#zmm*3Uue$^OokwU;VBks2FK;>3I>c<y~SouPveJVS7QDE>Xwxd+nQHlN<zq!<#B%l|S4>+Q|^ZW{t>m6&Vq%(cjN$Aa93IrEP7b>UhIQzpOH)@u7BXC`Q7F@<2?Oddpf+Q)C+|TqQb@q0mHoX7_%nUh?r-jKtO-&U2mC?K?gRIRb>YAAQ<^aDEj(X`3xmL-<fN!;Szfj+%*e!C-P2EgX1)2v!<8A(WqOVbz9g(d~AixKuMTJ9TnzFaxv2Hk_J^o>mB8vM#9^*7c5zpj<Ls@+hf|B)z(dc9nw6i0pTZ<90!SGA?uO!gBRbj}Ip;`$j1PG!zJ%TI<o4bX!U7gh6?^YzIJ9YtDb3Ms^5d$dr^=-+Jk#1N|hE{vBP}gFA^V$M!7`wli+rW3HKeGqn=n{JTwTPHsNA*OsxRV7*Iax$9r<pDX}<yKgFURN|va&(Z~C8qflwSi{aBcSM8V<)`Xr0wt<s?DEZ}wqjtre&tVo!~d1psmwf@L7+Pd%`I5PUqZXbGp58&o-ff%nY}LXwt#HsX3KqI@#@$*X%Kzsv=ExMi_rJ)rn#rK9BW|1TZD+VcmO+o1uIp4T7lbPq{Q}2^9K~=)MgVEl^90Sw^!?@JocU1CX_(+63pH`Hm|w#8sMOkR<Fob6j9{%0wwF+?Abs%`s<6zl_GBjn-XLb;ZDLF^~zSK_1o1%S-GyQt3{_=EXNVsk`lTPRd=?{JA>Zqw6~+DSp<E1p(2P<VYVIH@yr{Mc_F3WJD;88Gf&wmj8Jq-CFn&9T~7j2rTzkAJ|xjUTl$NIj(fAUJw`0^5jYcMWT`>Q(#;5U!MD=wWWsu1$Qrl$e!ggb*fcEe@oOaCOiYwCm-2=7LoHscWFlQ)KS?&Ph@()@8{4c{W^p(uvGsE~m*@xjA-bE(0Pdu^r=>7i+O$2Oq5Z7hF_{6nI=n%MpCWlf1x$>1I;!&BM)C22qV<%pGXcj^KX^eS*aPX)6|SWbWxR+PEQ-{Oq5IYc?+!t=)pG58%J(-A`zSA9Ji&>}ZEsM_m{ITrOOQ0*$y!fgcPG$Q-}&sqeiDA*y4^(|I0dyS!GeJzyx%6oe}Q22Hp6HRWw8sS$r_JiQTtOpK}4hz^P3Q>O&f4xqCl3AW8{{=$E=g;S<WWndhks!9Vh`y8>)8eLUYb7ZR#EpDy5hN(onudl@{d7GwOyZK4a!}CB>UXqLU$%3(Zu!Nhuo(U>{iwNp$s<J>?cr4nQp!jDK;gIZGk~I%JZjpjF^p1m2q3zZp7LC@4Z)A1mHL3UCVh1E4?{ODXuBQfOeWd4R%sRCwC8uE$!ib$hmBtqjoT6mB52sI!Z#cOmX|Hs}uQ`Rec~1hu9f#Lsv9s4Mh6tXxy%Q5Z4P%$~)E7{Z&>9mq?_KX`2<Ohr98*<N*+G?DMR_Qrn9!s*EC%0JM^l1U%xWFm!h=S0*H8R~-?znL5T3(qyxvN?aAZbB7sdN3=+@#MG+YVG7l&Q&2w&|{rC=pgp41#0Ru>G8E<nFRAtO-e)|QhDjkJlqtq+}_ORf6nL5wbs>}jWo22k%?_IQL>31TTu_^cvmyGvXKAvf&3Tso*jWwUB~?2;5`30(lVnQepf8c>dj}n?n~1$sx}Y+)1A5>`MwSmOKzvxrO%(_AKA_I%Ru?cZf=3pR_06nl6pJ6a!r=RJD}d1J3LjwNH;8|E^_lTL{l4bLbb$hlrjJm>H#dCWipz23;71SUDmads8UcSj^qP+jmI>M-!N^;3anepUep)ReucwwJx=4G4Didkj}XCqdvk0~$9qiWOpkESB&nO>mktY6Ae%sRBs0rlbQI}Q+p?_GL_|ugtHW6mE(_^h@I3meA6W?5bi7gBf3F4^IK&HBCMAE$(9fI9k+*t}=5On5(1oN}hjPoCh3rL}j_lQ_SXXY=aK#8Uy#AzUW0}~F#{bGy+s@Wb1`_x$VNJA75E^LmZ%+hgSSlUa_3PUlaq9<(6Uh*_;OF`=3R=(qmH<-m3$-vwh42!Il^^$AX%sQU?Lfn|!E%k1*B9Ss#F19rybV5J05w$Xszje3gviOGK7T%Ywt7sA(@5kxtXg0_2{rXevvnxiXQ3;;`H&(`S+zTCVrE}cUXw`B*^fKI+rlPzFY{b_c-odX#kc&pIj_NQxHW;Wz%Ei8v<A}4m7`X@mb*~o3_vj`idP&%Ad7>}){c|hP$pszr-EAhaifbvEm`6t_YPJlZvEQM*xd?V?Vjd>4WCBv-+i)M8!BpSYz_clCyKdU-8pi*#sJanY>s<VP;2YLiAF>VhK-VJ)KgnzztDZMu2G~`%z%q|DC%hxPvkGA!)+cpWt>k<RY13!rSW&otP#<GNP(0+Lk-zrNo<Q{V1<Wf41uGO!<W0^uwR}}iBAs?DJ>4uPpx<6Mp!X<LAu~}ab-zFGZC@nd8->*-R+ZioZ#vsT)fB1RK6Gnd2eQ)Jm)@m=BRiC_j>T}Yo7(FUXLOs13`_16~kdKMMwui6~#WG+7r^ZtIXZ{Ew3JoFGPFjUrbx6OVWwq%fx$&%h?knuniyM7pKu?hKs4CA+VOlWSuX|Qe>*0>@>p<>3Kb_6_e`ArS&dSo2A)79elSKBPFi|4rzsU+k5W0p2a%fk$C3In!RF}Gk=qRqr7akIY`f|Wg$x)Wi-p;->qwsDusk;AYyA8aWGR81@hjNX%#hoPcGNHc6}%bq^oxGJ_}HE3vIqHLOxB^Pl~6$ThR@ky8<QeA0ZY;)hfwuQ3u3I1XE^C>Dg5K3c+P^c_q(3BMP<L<RE~YR&HyK=b#{|Ph<HCe_!>v#DFUpHY?_BjezKlTbZyZRc^m31-e1*^8Vj8s;A=;4IXPaeM1LNxB1hEi^Bp6T`&qpmD|pNvNfXPzXb`pi|^qksQ1e8IQsiwpv4AZQvN<v2t!4Tw}Z1l@<*uScJSBL$e~X9z?HLg^>oz4^2&tL$c-x#a{KLQXsD!<1A&I%9f5nE-V2wK;u1~B#lD!M9Wb^F18Ga4;dTg5)VL7l6j#;l5Ge>F!ulmtC$d0>F9yfEHw!Wg`Y+E7B2@gRZvQs+oS1IU^qTdbw*A|&f4lZ?&;Awdlz36>i>i{Rs7mJKN-$ymICUnj2IJ$6o*#A*_Z|$|@T__=1ix~IRf1I>$$uc~7=})VqpRzxw1j|dz;}gjQ4CFlYZJ-?DBGd%g<{64Z@%<ya2u%21Q7v>O!4$)Z0LkxTU=dTH5iPZpN<qy!c#+lTMs~Q0GHnc6imz)g#scepe8Ad>0^o!W~}R6PmxZd&=nVx#@TSglgP$E`|$e^J~`rmV2fx9x)R9FcHm<`fzZt22zwf-G%#*Q7cOnj%^L-U34&jVN$j+Y^0CWE_&rFt_<`dS$31c?CucP$JOzJ8<4VFKqr)?&SOai<dpf$>!V$NLP=K78PRMTk66vH4pI>x-%9j2b`g;Oq=@uBKbE^pqaf@b`ghfEG-~KY~D5RnnB1otBW9k(0F_FDAf<XpI9EfV3%q6fngD7=y#&5x34F{*r%C;x&lUVd)w`21lj-20#deU27L)^nITgUCyg*^~m7O-__LnKyrdlh(=G97ICkE}c~t0ho_+q;4Qk)`zZ4rrqTcY7-FzP&3RF^1UfozvVooumd?qbz`{pc%Ewx6#A<Z|YAPQtP}`d@0>cV*v7^``t+(TKfD8XauVskhat<=$g5gngS%CRhZH3RL4?Kt<%zp@i$jUO_11p)uLn*N)o$?5|<OanG_h1y4yrn!?wapL9N^D*<(65f_zz4X!RK<JP$CNjlM0N034aGNF8PF5xC{z#5#-fo5uDj8Jp$+Y^Ci8U=j<k!8bN+&(JnW9Z&5O4zP2+luRA(Tg6nWzVs`Lxq{ezXqYmr^-Nu>$XqLks9`Lx+~)s~jSf9MVkYn!5c+C`P8sC87LOH-YIm@4fWOyeA~Paz(8GkmKXbQO3#?Pg=F@tHh2qC)#TlbzhDwzP=0Ycqb#0S+>cJFLeC-+aBo-Vr#~m*lx}7j|m%pwzE+>#vRmb|s{bTOb<0`|(lcu}L6OOXBe$bTeL;aDL+UUXOXJK6t`wAuvK_4!P%9>4Kr}m`KZ#?`aEsfpK>DmWgOs0~Y{D(}H(K+%q?A-Q?Hg<4EkpyqmRNQ}|?>i5)_B|5hXE#7hz*)%Ra2P&YzT>VjE$do#d>Hubl^`)fMHXE+3+`63KBk&~-v4L*Q_Mfmx1~iFoOq7Wu>=wzoF?xRT6m4k&!3y7GWf=CrcaQSjYI-fo#MC)%3CGLZ5i3U&FPUxN99v|C78&qZ9hihgFJD^i*CB_GCO!@8uAK39lbeXZDw&P+ASGf?W}S-m*&|S6WTD625$fo=~ZedN0jNf`Ah!mN(8Z$C|jGtmuHFC9wEev70DscCUd_la*C!{AlpcpLWtFYlc~{$V2v7rXexnID4!E?kwJn?vX$Ksx=$E{AcZIBhwwF3_;6t2yHe0lR{<(pCwNtuH?YM;$hRj>XgE7M_!Xdop%I2h5a9}T5is<?zo_7bUx|B3HlNr!yiE=247<|?ej)X&iO|=u(4(g=qLc(>N`n-c=3WzLm0C$SY!GvxW}e#09!xbPp6X2i$KZM(?&^t%rN#NQ_41^|twa&V4Pdk9?+#p4vIi)Dhe$~5a=`v1jhVG1lSx4V&mVP>w!!qtzeYsYdw`(&3UorDr8DG5JJNw7)z|5gu<i>_%4PCzOx_0k4ORfAFA>a+!VVn~Xz|;)k145!mYn%y+7-Wk6Txk8A=3!Dengl05`6Bq;dp4uro{WD>Jm`|w2i2)k~S{jWUBcoaqfyHDbv5mtMUZXem8;Ml)uRv@i!u!Du^bED;O}E*_4gc6;J5s_Ou(geV9ibk*!5UM{ooZ%wvk9`8VyS5RnqI&iVo>QRc--?nxJl`bcy&F@yE&$a7CS4gE`Wn;at~Wc-`K=SMyq(m%>8L9{`+mbQ^S;yGd&@ROV$#3+#ft*AS-MKz65lR~~I0Fm_~>MV&(`!5+Zid`sH2MNpn@h@U#%~*x${7Z7Z4G$ZWQ4YR>j#Sd}FVS-(6d|pkSiJ*B2>){N7zI;)Lv#+!M9~$hZacbp5a$pX1|>j|gdFw^hFI=Os-hf<H(3v2vd4{#+r<1KsSUfJZdukOYDZcFXbdrWSojFa<03#TA-Xf(zDzV}^Z*57N`rtR*T96JdN<-PvH0-+3Vz2D10n-Ypod_y?jxKxNSHJcnv#cv3`iUH5ON*xep7^rPD4`#>I$!;B!O}j|B@r4>>V~dev>;2WebFH4H%Cba5*MaB}+C8Wer4ITT(8I`qTDQ#rL*1ur{x&L3xBFyeBckTP1}(``&D;`kuh3A^<q|8ySpGXf8<i?2z$e&Vmhl8lfymqinrg&)MprmbE5jt)U9pGMS?d7*|Y*5<DaB&T;dN;h|c8am>*PX3v7jio)OKEZf=dunp~wwiI}tzykq^x)7NXQ39BAH9u@4TR02@3s;hgSX^zfJ99r2ooAhzlG(pCeiPH4XWt2N`8IK&Td_1etDuc(Ld)t?@h@63Hs?RAp1mXI`&OQ@>n1Vs`i%IFvJaVDB}Nx6>fIKR@$FJh^dBX`Fv~l(HQ=gWRAulbOEl8`x$p%`5r1w0+8`IW!ybz_NfFE^O}NVKDl4?t>S{c1qOQc4O&pM5sRn*qRxSd_TRi!fwF5)t(5#ec1oVJk9fwxn^<<%BRStdQSM9kj@eaF~_mZDyCjmNBxm`~)BYW9`W?7ZQrg_UL2v&hew<!K@*9MWh866KcF~u$mH<`EF_mDl%bO(8POQ=NI;xcB>j{~z+H9Yk$c}Akkdk-)#EnDUZ@SE>eYQ6JB2p6<8;0$P+(A^&;<|A~ID|e>U^iPx2qG}CfTjlN#Dn6wa%BGK}c~?t#M%(jX8D<Tr+#%a=?3C|(gqqgt{j$Ztt}ZO_-C!u2_IhkWrr06s`hLEf=GC`RtGYj;*i_}>D(h0mkrx`Jtf(#RE#$c&wDu9NMY4~>|DirUZ1Iq`xQNwpg*{lKDr<PBx<Ydw0fpO$s;w}Rap!|#ZBM+vcPfk|6yO=xrnUbZ44t}8pG4WxOJPSYJ;}tr8(dr|VaYzIlO7)rZU*Ip8ls=S8{7|$M~)|qLMyxrMM8;CyToGd4xCvTYJj_8L6Xe|n^r<FK{e?Sdn;RZN;s@7<_7*vBsvU%Cx?A=byWR1l;E+)70Y2gpc{x6GVZmN1bOa;;~j}ltPIZjJJvLj)o$f(q+pWNHrQY=M+9NN8zE-lx)nX$oDrp7EZzFu(b=^Hi0q}Cs^bDDT!9k-WA9E~BA5l^jxcwben_FkyYqv=Zz__MEMVwd(s6?3-JJ)S)`mEA@6M0Uy|$-se^XUeDvqS+63#Xs7)mFUgH_9u`N5hI)$!5!@xY%v^+9*4<+~b;%9YP-o8)I1x;*A}nl8lVWOMzWfuqtz|C~{=VaJJHUlOy|UT)aYC7&}-xx!;^G}Yc;O%F{KRX)PJ*s1Ddy$>U&qdO~8BU_{nuf*&|x^@Wt_s>6-2=dmz*&1O@_yNbNr^Iq&+xCuoUX1ED>Q0fn;H4uYtvhsmbyPhb4lg7YFuc5=!pm#3aUbr^?_EI}s*TDW^>kfP!qPw1W+igGiie)t)Po@3j!FbS23n#|VmyvD;jYZH@c=M0n)&nn`e1NQ;bOsHPr?vmjUi+U$_@(7Ht0Y4j|aPK>tMDaQe@zQD%Q(upZgi@@%5!dj4}Eucax!4UxSXi({{p+56ppq+wJZWssI5GRPIzt^}hrS3aYuVH|awFGT(vJ^?{tKdo>S=h~NP*$cnx(sfmox_f$a)QWlnuD~N%x;hUr^?t*+1*#ZCm-3UCB9gDcD!=~j=V{5hbqJ=z2(40n_NMbhXwJpf<geUUk3Lr8*LZS%~nPr0)uVc$vT|y07epk9>9H(@(7`nlQU^cdN%c5o2U*L{WYb{aE`QuzMZ<LxVcbNlarah~ex&w-cdQu6I&D&zUX$~*{B7PQvqIaTg{i!gLGKe^_cU<TrB{CNa$Yz&52QbN*HhC3Es@GqaHSB9#0LE*71*0UUI`l68{n6sKqW~C-UBqfV$g}NGlJTeSVQD^KGs_jD0r0?kW+k@kXlGsmBO!*x*lXsj_vBpefNx<{QU=5uQn|x+goI;MF606#rzrp3{2@|#N|R6ne?#M4EsN?9p{ARMsDm0x!`;oF_y{_jr6AD8au6(8vJEgk?TO>;ZvLM&A8di}Mnj~fbwpTzGBlpLElFV9%}MPtxi_U_2&*;Q`ten?$=v~p05+q()eiITo>&^J*Zy(N)TZ~u?<>RQ$9k#e0ns4jnKgWZdKpS5bZyGmR2)DsyV>nb!_c9sRJL>hy3y(f^H9b`;OnY?;WjXpC!F%@axQ{W2n8c;Tx$%@cP7LW|5Adpld)^7V0x-!{>&6@3%fI<2GDfTt>@3L6)2a!X6`ywGBLz7sqpR-y1rXyk89^)0rzo-@tBv%TMBhd-pF1{TkZO};L#HSElvG+@pOO5sM=!INy%_g6Dg`u{Bc(By6iQaVhj_!^Gpsd_jL_<nxap?yaAb{JX$*7-<sObTkl5nypiVHdiE3;8F#})uxuwbEF2N4u12L-4kx*7<m1QaU2QUBz&V5`zmss;Z2NM1!B0R05~N{~TE7*BtSk`A4PvlkPgU;!F&-YU4;&BAj#=oB&Xtx#Be`;4D`M$vlJ_--;nqbudS6q{00>qef~@=6i$auJ2?8)*>|Xa@Pmva@UJedmVzFDyu6+OX`YXHi@cDzaNP7hF4b9;DCaFWQ|5ffyJghGwmHUnE4IWUJ=JCnkKsLm&+Yt9>nA;MiB9V}Sf4Lu=49fH!NHHdKo?Q*@Z7*Vu-?KfQU0`v{ud-v=nXq$&&U1@G;z2B>UCovn`@rO)x)0LWv5EGDmj@yC3fQ0KRS?hxP^fcovJGP9_xlG0S%E1#VtQBZ135w>8k+l|86|A$J^ekFdXMSYSPf`h2Yes6oIMU9HxDT!U6`0{d)9)pU_eIg+pv0v49Pb$I7fqja%WYN-z3PvVce_gK+F*wXI2i?r1!(C-<X9BrI#3jyylAn6Ksn2MOti6_^|sSnN6Bdf)OvO+<zC%5U&h>0W|z3hcZja?%sd@EQh1WqPnjxZ^}$$9RmSY?vI9lj^r-vpWlwrcPiP5B>h>@w?`Zdl!@D#*Wb<+ffr79a|nTdS#6Zcp>j_5s4Cm&i$Y&|s7E6;wKi@yFBWut0d}g)@NZOlDCIXm`3ECTwUq$1eO#HrLh{9B`*<CW#?^aro{)AR5M{C?cHu+Ua?$l&AIZ|Xxft$<uE0_w7|Q)<5b|bXZK8SLidXFa_oLy_Ni{D3(6!Bq^W=qkTH^Go{(9Kc=fhHc8@J4+96<Yfj9`&#PzBNz+K=ahXL09yrG_V}gD{Ou{w2QDlqT=}=|PDNtzO5Mx<8x9yJdIbPmI7F*$X1AGP_YbAQsA<I44a`?w(mWMmcb3rTT3m&w5fm7TmNt`<QoyY5-L%-Je5tqiUEW<Tcy+*cs$jm(1u<NeBt^RyMiIk2UP5A&F8?(rTSKhwq`h@uEK9o#Wx9_)7Q+f{AoNQ&T8}E7N<A!qM=HAhXmh-Jjpd$DRrjbbql!I5r-hc$qOLaxn<GvtSBo!N4kj)10xPWEJ5F;?L79%CTyoCJOBlq%@YzM0qCOxeIsHaI9DZF0Qa*A0(TB9Yk!ifpL64J_Z7V>HujBlW2BOqOSQWFxs)w{ll>Ch*QwZhEld;@HGS?zrQ-!JWG~JqE!5#tp*gK#Bl!HhXm?WS`a*&Tj$K=ckYf0+M&qyj=M96KZ<m#NU}Lv@;Z`WcU@|1)Jz)-Kv(C!Yl;@~KB9JhQFBa6E^F%n+|S~n8U}171%`GXp`4n&m%u9^Y%t^zy3yY(Gh|sgkI1l;E6j?zc>C_j&}M-q8w2t_dX+4UW@D!Be0?>eg77_gPTB;**vb<X=-s3BFn0kM&JtrHayc1-ME7jpnl1pLDLbVZFM^0t!z9g9tLL>R(lIs*EPaLHu-w6kb|G<VH%S4Y*GbwWCf|u8(2}|bVQ50}q*xH^?J9arLPx)@AK1ZtnK=a{8VjD$wAOSii4M&s4#HGmidIZ`mJ|*_1sb8?up#D_`;21J+CfCj5vu`l6l7S$ThZ19Jqc8R@c_dIt!KY<qW@}4-xW#j>xIMo`I(8Mc|cw2dte$MPp4nTLV1JpSB$;TakRBts_$Kl>9A7RA&Ih+pAwB^Ff!Q|xNi?iy>_U)Pz!EXoIV1FPiqUs>3L;=fpWe;jXhw$#g<?Lj}AI&YRRRbM5OMikAy^FmoOUb`R}w_O{&;_cU}+_%KV@iFpO<tde;6ST1`pFXkN^g?_OTm)ZLM;4!c_>l%iS-F$)7>)iayvjI*7B;f@wacqL#g>1DbDuZiKVrI@AGtNcX8l!$B7X3l}<Alsn7=T$F^SJi{H>t9ztw4ji5ur@)=C)LH&6&%xbW6v2vIriEh0#C8^E?nEUuCFa>bnT3t<BwRDE@l<j?d=}XIEn!KO}WYO)H^I8zo`-yEQ$U#c~>_u^)UoC$`v#nZ9UFh=@gS@c|I1-`7z#1$=?xq2^KK7m*h{&j{8^}6)b5nn%SR*_x-;9hKK5Zmkn-V*kqqQn%99%167DxjuPJYV&;0*Xq7q(Jog{+E`Drz1N?jZpl|rULW_FQu^hHs*i<E&A!HRN`CjShgUEayCVWPzSfs2R8PpDy7}2yrJ}V;<!oOHQVx)!xmy#Fai`tC(;GhL9WU@3c<B&c=TmcKLPvQ<8Fo=_(TV!dbs+ZzTlmRj28~9`}I>GTu=0K`Gc(Ww9AfM*nwlHTcMTf|3*Ad62Sgb{IDOTa|=8T7A-l>0<d$d!Omq^W{zdi1ImgCWF;e8~DwNw?uN4!M%fCLqZ;zp%@s}bf&|1`O-kp18y$w-!tT1To7ZDPwtr7t~>&J3X(_A?@5!hMy73I0T-h!iO^vHxujIHefi!J!J<$OGW^h}_KPpfe;Jt;S~Gvsgyt1Ggth)^6!SE^w4A7DB{;%C+slCF+c~zX`>V*4CO)95%kbkkBf)dGno$Zb5*bvn_qkHn>JLQRxm{y|54RGLRl8r_WSK<k*O?P<eQAx)J$d%%Ow~JK!YJza5EGkvE4&oBRziG{B%L!sqOXV{sFvEZZH4w6N<y7>uw1WdsrOL&Ro8O~3hV37)H97vA5f(_}hPNy2v4-zyyhXT)N@%UMJSRAnutL&W7kBtZmbr8}zvLL+d&>FvrEDh5bDeniS`KJZ=SwL06OJ5?8KX2xdbx@J@96*nTKM}WW2MK!ait9_1m_OrZ()c3kEI0<+f8|>q~*v~R7R}-UTD?^(T#3;%~aK35uXP)hr8%Q#8&sUULm<m`al;vk-tpCVGY&v=~siodBCs0Aso$AU(p>Gi*UNZ-^;L5h;V?R39-_2FoFxb4<m07bH#>Q4Np{nMSeEY(Ls*FZk7SE^SE{Ov!Rn`%XW!rY^OUIqE9ui0Zp^|!s;bHdwP!K#(XnflVU;5&G2UdhJqz!FzgvYd=tH-sMg66$n9{2v@FnksvF-qf?6y?VAcNISoZ7&V*sAdK8l`_xZ^dW%%BDzNHew*XCv*gqzXC=^_^$Yi3jW>I#s!QwPBX9X^CkcK9P)(7+c4Ml=65Kqn_*@fW=Qfj9>@>Q?0Y~}wc|v|x<<$0@*2|vu__>N#S&1|%jyOU3!nVClX)VA5FdD`91$Hv&TQC@aQHo9$R<3jL>R`fV(XEANi-@=F*Hgk$b+K2?4!fS2>_8y{*%RcV7$dmFipXBujXS#Y>v@=#6qa!_%<Smus*O5`uve<L+p(WlMlp_b4jnJz;SO%Vi!<67FhD+XZgG8_F6HR%Rr~8DTxgA1Gmw<D<?8db!L-X1?iITn1=1arIYO$0nT7@|wDv%DK-;w25>Dd5HT6N0ImDRW)LBOjePKW_SP3Vse6`CuqZb0o5kWUGw<U;jFTO03<y7G6IakG(lJ?}SRi}UdG8Z5KG7B<x_aY6SIiW<~TFx0wRRr&qgd_B}VDYH|tFY)D6$`$fQ?m7};JTQ6?&q%cLgJ4*vd+YrU>5I|Ke^GA@d>EXB~4=8$@Q*yor3Fh&b-8d^wpkLQR48S)TMAUg>2GV<|En|fNN;M5Z}5A;DAMpO@O72@1)~)G>iz&LY7;(f4BNJYGYHK%lr2e7Y~ngb?=A26tnvoCK^QhM(bW*kLUftNx{gz-@g;Fi(Dk9sTQxPc@K@Iq9*UJJ~0SUcGX%*&{qyD*;vl<{q1+8^`xLB@C+u(SXa&O19yhvR|gCRZa5eo^cS1jHK_DO91LQI1cV(~Y35ZbLJDExum!=ILH7@AO~td~_@1h=K$e>#et2krgjkjc5h9!lo{A(Dd%8-Ru~j;f8iiAjXe8<Y6yB!9db@zcs7;VM5wAP8ej5|K4~=<;7$BAM$Z%3qLM3iYr7a#QMkpCStOHU##IL|#O*OZui9q<gBaK$f22zqlH83zCEQK7Cg&3$BpUQX@*_%kBApU|PWK*IJ<ol;o=>g$`DVh~B(c=WHMEX)+O#--Ai5huTxSUK|Z#6OR$Q{ahC4zjCU=?0-rxL}&z*ZjuYCVEfzY<|k*_MD!gY!+B=wnSQd8lsLlh|04zQPy)AJ4P+kz9_RW7B0VxH|Z?6{z`54aADID5VDN`trKe7R(ad5gk*603GjFAN9<N#Auyw4kRbP@a(iaELMCmDk@M5NLd8v9~eG*r0pRZ7_ps4NGQA@IV|DPxDw5b)&^bxKKaV_A^*u{*^|$*f)Y-CEpGyMieuP{rW9#ctd<^7W5!=kwW8>ifSQObn6Mjb^FP?-ktpa_`qTMhniVt%(G9AGjHVOnaY`F}iZSIt@+v+VNCyQcdI|b*7KGUbTKfv?5In)Aaor3a9?mZ0elG%oGmk6L2akBWpa>-a!Yr=p8#D2frDFJIH+{<F@Uq8DD{;-3{)n3c<*Wd^f3C%PvJtKaAek5?=eOPag;9=6tz+@8>*7g@D{->g-U)PCvgJ#B#GIiTvR45oi6dRgCfD)3xEQKEO*#Q;7jknn-?K&Pnl8ocLam7}&*wF(`3^E|2;ZsilxShLep9B47tVVA{=coOkmUe^NT~!PD^Z4KfnJb{Lc`)|W(=GOagd6b58y;n;<}G17ta&Vm|^<Iug|`)#{~G}_w>I8%o6a&sG_vul80V38&S*~g!Yq~%l}~0r)pAX@#cl#<ov+hl7V9eMq!y=lthpS2ylQ2X>9`1ZfuFumT;(Rzz`cyEyJzT3q>mIP@4~ZQVGWbATm~A7R`T>RsX8V3+`1KJH!G=5^icbm9Wk#XsOoLOE0@%Qx(|^Yk?4Pr1SY6>6d~}&uj`RK}l9SnV)`LevQ7ayf&UsaSl#GB(e!wuvtp3wCZ#I@BjYy|H)ja1_rduE9Cidth$1`j0L$Oy155lREKsUQ>^23;`5Jpo~Pk62&thRKDV8pH5)Rn3Q22fp$W)@_r~I63IPyhPTs|0Sg>43%-VV`Mz^D(vz6_6k5;#rGNHAnPurFBkC@9ygNK?+n2Y>lr;^spO#Pz0f^b&aNHNUQHquGy{!57~lv0#RYQcMMIiR*ZS{~Ty5jz6#YGh<adZ!B_SG4IYz^3502}aSqinJIR1dmrASgrN>`UGQJ!<tLeE3an%#W!UZz%*ht%F3Pxq48EFO<$^y+%?t+KC>2=Vv+q2CqtSE@UbX=u-!6&+BEwye-7G2WY=-FQyHES`yAUb+uD>|H!=x|wWXqYS`;rg5Yj1D2oym>Pe}j>?x^X3M8L}tCIy8tSn?Uj4QONFKjS36!*D9$4<3<`K|y^TbKJ^e=qy?3Y*k8ei&UyZ@*$Nc_{0_$^h{t~JI>yDRh31?s!2;nxQaGtVIJ3fCE7J#JBTz@Qr=jU;YxWTTMe*;QmgkC&$wU)-V#wH=lSkL^dQrDCDV!!TCOGtIYv~;$QG-#Pps1ylPjg)<mqIAW+PKNC##K55f%uf;HVU-#}Xr&;h^2X^3!#-Wtdd<h#sTSb$H|+O{3V%omwZ-*Mcr(4f`{4(pk#HbUr`-1&M~O10asF+Q<9X015ylU&$IjyyC1^$^L8NZ&OF-yU%-bC|>0N%V}3K%=sX^j(W8<og4_HROWyVS99cYupcZija+hE$xba6Ur4J(1lF_D?7?evFo{GpnVrvmV=i`hld_Bbxwte6GGwCFtoqqS{^}&Ba13RE#neF%C1|U%9ob*CreHxoNd-Nx16G^Bd^XnWs=5GP-E15MdT(+vBJK5S;nXTwsQav*UL7if0vQ^Bzz(w~yV*Y#lL>O+{GAo4KK7vOCa|c~g_+5M_9|O)M(UV|GsQZbH4;tR;$2M}2{sf`E5H*(UNGD2|4`bpH<R&G1sITeNF^&0cAJWLY$NMK{-{$SVW77-im4vy^(7Ebc7xnG(NMwEQJrL;0sW38L>VaP2MW}uguN)ypd5w8m{Q)B{To^7DMDFIS<ZDy7ht%u8HzJpQnMr#yAdWHI_j8x?XL9QiH1?0hArRfh?o@Wauz-%aEOF~9%O%~e3`Wm2d_gN36MVOGV$hn{F`<#v~k{K`XUBtitm&kOBMkU=M0T7@X4S&i4=7Ov5Lqc0SF}sO)bHmEO(qXN+T$IK?e#n8HKPAVo`Mp=OH0t@-rl|riuyotVRF;5@}Q}5V|@|IPy768?1Kd-L?Gj7p7HH^|HWU@G=_QNU+2dnM|SWL(jdZcr`$tDR3@-8vhDuPJby755kU?wQkf0JPux-hnZvF#mQR9p3q3d<Z*3A-1@$P>ZV^srtf)UKT#TA5yNvWdwZ3=6o?MHlrI+Be>H!>+y`g_4iE!Ad)V6cB+V*C8DucQyrk9yd`?{mp{|$;p6((z?TJoyX2gY<Sl|={EW+$GG#=S-d>ESeoIij^@xoJUtPkXhV&E^eLBnQVrNv{YfPSJNZFE)J7wAe`q2gh+&D-hTC0FAd#0?2uN|?`5Mob+_ttv{&$jaTZK`H*g4Q2aM)&diRuXw{q*K0$m1ZVvAtV%X&k#UnSO;w}7we?xYreBTQNcKgPkS)RYw&jDU1{10>g_3gcJFPil4}woxe1@VEswdQ@s8jhR#-KfHtzrLCK~QDNmu|Bm5h#o4eA&7cDVJ(pr`$Z5RW+3s=HfPBrn1jXrB@#X=9}sgRoU27WnnMj%uwJq0|;dtoYM+|s@MnEW3`Luy#PJo=T)FVsY!sibi*)jV>YV?*WrAbV-ZMH%ywa;P^+3BrPw-^W)=8i^q_*m3b7XC>K?@Pnpno}P0Og(eP-K(?UB{hR(RYdF2^g#syu4-DRVM@0(x(2JuqTONoAA7A{y(k)xu1IbxP`Mn*(0gicwX~gss{p(i5DkyFG$$e$PKKrch4Cl2Cc%Eo*24gvS{NpZ4pttTU|a9bV}p1WFIfZ2ioyG1-MH+nkW-2Aj&n<wY%q%?PQ6<V3Spn~V-5EfS5)Yj6oD;0Cac#?|?Sy?8A2a*yGO$UPvt%bniPyOV!)R&{rzobZR^vC>!7ocT~&l0ze5UEPMJSorvrrjy%7mAv(>WI)OPWmRic@<Hk{r<~sY;K(cRL8j4w2Q_T`RBuw?R>|32f+}kl|Agi$Fdwm^<a#wE5(6+srTTfGJ9P!hh-xy-n|v#8N=aW@$qxvKMT)%T1rikBlCTqP>Q1ewL-+T9c!DW8b_8U}4~VXccom!zuW=55NG25VAhKMQ919SOI+6fOehl@Z$(~wd`5^=$#n;Osogc5Gl4q?g5;s2I=xz!ko1cCg)a)8{hfXg(3;hwwp*wmj_sM6WPI-af^3GD&jwubwQSkb@aS-z&hmn}hA-PT+aFbtEg&mRr0B2{wDDDTDDQ+jF)bmmj8i-OxraZqed?5P{&-%hR7wSTZ=NFIj)jUvMqEtx-E>-frTN(p4C6`bi&OfiMzHR;N>2;FTmHaOV;}<)h=;LuYldky~L|Stt7eyY!3Y}j%K{=Zze?Pvj9<3NDYv?fJjg!__2G46<VDJ2LEl4ZrC&-lZar^V)%8Ek-jFG!>^-?l@6gFc0=Dw#6Sjb;g8c=WQ)2IkWMi)(NBp-h|Z%WnmJ!>o3XU+LcM-Ngo|Dm)Z2sw^(t=V94r;5<zSAi>!1wD6uh&|=#@<}E{gOI>XgPVgBM@2DHZq9!rCdj74{WJQ;--JYU%Wua{6po2f$?tiDufj2<62i;l+RGf6&n#@?F?A|=Y)7{tz0Q+$oH-pi=am9aodF&4VmG$Ie7fTycB#_UUC%|JWmk$gDwrI4t_sA5=HT=CC1(ey9_#}$1VqleM3S*3dbRuoRrPFt8)qXT%UPO~z{5gC4+RB+MGpC~*{<5508aUABmtg+@~N!jYs7lU%5v_r)49F3ER%6vAG$55D<PkvnUv%YpmEhtO$9A*C?i2Qy>Fq25x9w}-VsH{;+J(TdR7$apH%EYZMU^w(r4LMS}6LY9*kYp38#D3SV-;f*Jl_>RL;g@w_DnJMno=(63$qw&U_yk@&^$@QBlG8T=I%u2d0H$PP8nOmckTtEnhqi^>i7*oP542*Wty?3@n%Y^?(~Te{j7KKJ<D$!!iOAWNW+pn*24eC15*OkU?M8v<5Arh1FW-rL5c1@NwXMx$ld2shhO1`zy@Z*ZERlX3@M0NkkY|CB!|o0t;kY3+4)f2|ks8eL+W%x*95qrGK3N_>q^D9-t&4=3U8uiod!=)*-9>+dcAFf5JFxnEt+KdpebWzt&3B9lVoS<%v)w6{ntlBeqY+Piiwke`VWLKV+WG%F|PAH#!1<vtk6rF;V15)$n|JJvVd2B5HuJ#47Zp-M^aKeg%lB@?48Hl+vbB->5ui&YFPpf<HkM$zsw#O1a}dcPq+h{S5lGKyEACW@O~+tTs4FYOdgg-$%nlWf)SbCR|r@=bG2?rIGBWlmUizDlgx7*Gq(%%%T_HwKUtYp<Yz__Gx+oEeBj&dAT?mj9mc|u=`77kjTHJKPGYq!7vKS3>GrlGq&r1dZMn6j)k~X?WK<dWMeI}Ty`+sacUzXLlukjKPw=!kwyY2@I$kfw@zm2izM1ZD3QsKOz~7+eABGzsTSoJu)az?hFtIxY)}R~19;2JV|C|A2rB=wu`Xa*P;IGfmw(UQ)5krh&D@w48dgeox7D{^20|yYmLPcOdQ(ilr(OBwrS@zD<lI=kaE=L>IIA$12;&;e;^yYkV1r}#qj;TNl@!Rf3d3?^eAWBt0RK*~RG^476|{LEYmR4v760;17WgUX=CT$EC0Ch!pD*0CYvW-j&8UIv17SdA=IlWr%)vlmz0Sr#s2l?M%4`yheyD4`@lR6(Ribmx6gewME19aiP0KcAEcjzf%zo+e0vVb;{QZ9jbbAc_4@3v#rz*4T7GG<0PztP2kp_tYBdcS0!=Nuf7C|la&W^u^qDvLu&_%%ALrpverhm<LFv&a9Se*<mm;g}La=`=vf9BO$<W(ba{-E>*n;f<ZI|2S=%vto=38+WnO6Q77!>PebF<Z~yga+uzBNNS_)@(>NV*ICh1N%UpBLM|k)9UI`?5{+UjCp$>yMF%aFb1|}%zF4vvx;Q7FTZ;Xd|DxpD!|Os#`>?mDo6)-hWp9V@x=ddK!|SiE3a9upk|cV47H_Q`a^AUCzV%rmtgDGr5MwynBl(74OF92p>r!!!U;EcYL#YRR3^tZyJ)<+;Af^kO(d#Th(uAmM{K3Ch&~8=3zY%IMZL0E{{+3tcf0sBHg*I4?d8{(ugj`4nZ6V}u2rYs(cDfYs<1?$X{v7)tr_0kGJ4s>{;h6-Eo8Zw?IO>JIp!@CNl6KCnOM@C<lrK$*?LjD9o6Ytc}o}sdhN|&CJ6Ov<h!23=R`@c@-t5la^5>2*(86h$y(I3?bv&G^mc#-H1%X{bIE}G_z}RFZwiRxpss-((prgsA=y^D!Jp1K%Zn5i13%OV9SwzNC>6U{c}mRLiZ+c8L7o7)CAuR1zjhkZeZVfi7^g?PJ?@+NtK#_Fg#`kosIyLNj=LNj|12O8Fn~b#ydAqfIFO!$=$tow*}Dnnd{N9SE&U!6eK^WFc`>k%&29fv1g*J3Ca{x~dST0E^}s;vkbc;7L$HAB|BEP(7@D>Rkt4!lRphE=vNM|j1b0%!L^|x-<SVxQIccBu|KHaA^Tv*rQ2?*;r$`T1WXAT`u2vBex7iN(0QQV$6)l^<CNq<Jt8KOb3ZO(<XlbBaE!7t6H(BXkwBLf?d7Ya~1dTOul9{pnzR%xt&Jz^xYIFWZvEnH#MTDb?Y>KkN^KVa4-<^w=uu|L@t-Z}=U&~?C5jlvJCOPGg`RuB4YaqX_&#+@dMg`23NqPl0=?=G9g4b!jQ1MIsP(eZxc~=H>$u;0W6c?5sZ!V7MKE6?B`|SELue5Kd&j!KW<c-UwD&V-JqY8-2sq;`oy=crM&-tsL6`Kj8EMKqgZkDDr>E7z@u~QnS9o~ZF_xaLjP}uboHr5hh;=^kiRY}{>J2GEyHZf??!H@`x+^P6j83*8=>vNM+xDtY~)R{kDL>(R$$xWC4=I*oLy18;U@8VId<hiC20|Pu!EnXCt<LHBN_+8c;8rLalM!eMM@lSs8(T{?}AYY?R#IW4|_~LP+6cdR$bgu%EHWUS;eRV%V^aLUS?xOAW>2*{w`lP-0a4=&L>G85`rx&9PseJ1ARQJ1Mx`@%fL7!VHBg*DW#^mjzf_@GsJjV=l0?csVZeL(@u)svX6>;=CWfze2XR0_hc!bOEQ<#AK09o<+)7vK@hG(y-;Efkyqdcjx(gYtW58`-8MhkS}yT>?&c&34gEL0uzIBy>ou`MDh)2NuOtiGGWomS;d)d9S61(Pa|wbP+c26z@g3hJMS)#b~4SSR>!g|m?gf%n;KiXYBuGZ6dL;k7j73?Qto-BpL_`VqAsxxvG9f4g)yJpaRPd3&B3n5H`1WK2WCqszS6@nr-qxa_Lql{r?2vrIh#Q(`h>8UZFQ9&Zm6LBnPoGrJ;~DAfi4@Uc=x)r?zY5lZdtsXPun?zhS%|8GV}!Z8hA=#QE@7ZO#Zz!+$7n|(Ucf(b1BZPDSB-UNvR_@g;TUn&|>d@D%`3M;Ej<Aj3i!US{F7J(;Ro1cIf7Fl6naFqBRt=7xb9CcSRHWj@>yPmw&##7h-Ns*eBSqD&F2W*@qlHD^g*zy)Jz!qpq$fH`yX8Q<&%}_=LuJ;+YvdQ=WFe6$sJi4R{4oMwMKcvqYTB0}}8?s>3zeFlz!8ED0N6@vPl?HL<woKk37iCrIjuOy!vCvbiOi|G(nk;#ICZb+6%m|BXyixHp8?6(Gi^?*O+B77)(Jb=Bzfq6VrRpLk23s|0OX%7R?2Any>4`dlzaWpM7jD!noE5AVLfj^>2SDX182*7QGDwQAyw#K1hSLbh0c;)F2k_ugaH5DYWKfK%aGfs-#oqz=QwY;dv4ag{PIo5+{D^Uluz}>XxCt&Y(p#3Hjztp?PJm%*4Q^UyPHZBp5cY=N5ldy>f{Lf^w{DQZ+3QR<hSUl{K_3ih7PUzMY@CdUKtqD;N)1rQXj7+ygicV#+>?cK_eN4$?sJsbRU+`JNANJ18k9leeGp<{wh_+C2+q)OG?kb$pvlz9{J&aO9MKL_(w)h|T}|O3xNwdy5OcRZGnlZHCdzeFRKHU2l-+0pn53g<Vj;ocPu203jT?Xcn+S|76Y~-e{|Xn_l43Yc?ai6l&?l@;xFZp0pHrokyO-id5o>0#xs`-UXIOt(Ob{NYbVzuQC9*6?gC_H=PS>w?<8NaV8<m{X_1du6=P||?zxe5ux3)lfzq>01fQ5{-sZN<j@ajVc8;AGwL9`!|Y2q<XMQHm2u=xIeWZe@!OG6)Cl_7Q8uv%>_KNtPNv&#laahgzPiEnonmcaSp=ZC^9|4`zmvQS&BFn;hp53iTO8vd+k9_kugY+sf5Ju^Nfhz~bmYoWnc569d;1ZW$gdh_x8c41Nv)!QfH%OR21lWL>&ZFfEYdM-nXUtU{}mB*XDT~Oa7Mhe(+lj>Jj7yaA1@DA6x3B=yODZ8$enCeJ8WFJR6fDN?B6=#fOl0)>yv-0d#eSp5sNG$41_wo0}U!{{gN0g4_Mh4xcFmV}@ruK)uZ+H#W>R}bNTX~=gvsc>5L#CnI`Ay&ij*9TBY%^WvP1J{_%Y$aM-AiRLRnmy8&R*Lc>;=T?7^IEdGZKCbGR+=UuuWG42?eO@e4^L&IJ5WyE{$$TPG5`7LFa8Vqs~5t7-7BK6h^Ie2G4PfLgRi-3MnQXMwm`z-x1&Q2tYsKNTE9eRl|_)&B!smYE7taog0{;F|BloUzlJ=I2Ho77OGnoXlAOYO(vNSG3>Yzp?KQdf!h$-qnMXRr6Rr4f{)Tn6OZpm*AYI_oH$1xOs0~pv;5TBplY?h$Z68_bIkuBNC*m}dB|bt;}n-6KI@aNI~qWP+rnf*4gx7;{PoTkh&*GhBku3X{E(|+z3_zN;ILqnm^q!j88l5=4|PV)vtRrd?a?L@TLcc-<jl#@EvKQ&dtfIJJ2c5+8fjGa5$$WEfk^zqBp^Y&($zLkKgocH&jt8L@B(crMiX;p3%*z+689~vu$YO}F|*Fm(`uvBs7NwK$cueNp=hGx!I4RaxL;nO4P1i3?j!AL+?S$C6MsP7f}p1GfA7jP`3Z@6nq$~;c1)}8QUl=<#X>3@eW@1uccy`9ZEiw~;<{)ZP6qyTQCigQRx)u<)ccyEmFXf?S!fQ9iP`cD>?Ih>2*Zdjpd~OY6wb2oQ|a(rkk<M|_fU~|AF(BWY0U+<fL_g|W=>I;_KF2Rn8z*`%3L8%HY%E;uqK0sB1{TTp+_f3!)%`n&+UR<Nr^1?PY@D8aO*)7KjbU%Kg<D-43t6BqOCg_tQ<_o5U(}5n~oUDQ|}rFeBD(HfI{yO@y29i`DAD4POhUs5~WS*jgB1;Y3ukl`0r@FUW%1D`aY)(|LPLqGloVjA=z{K%nm9Clb_TP?bq%V0O&Uv9HiC;n9bQ6mxSLJG%YQz1O~NGAzc&I`(1(rKE#n2a;i1{!4Y0VtS#&b6a)Dp4q6N|<Npf@(`sgIY9R!L2>lp155;ra0;gvfry-N5$n5kXIykyX@a`sBMVC{@FX$uzBav$SWTP<^o~F#3@$8^cP!PG#^wYFTf!sM~Cv;#$d%}_k+1eR_)UZgkT|)eCDi6TXT?1bccmcVjKQ(5RQNbD$X$a<E6hn@7bcJj1#H<&lawz7Q;yb%e3&c}ncc^5FBi$3K@Zw2xjj|U!Du!}Oz%vEn4m2yPV5O!c>Vf#Iqh~6T2^i3OL>M{vm*{A1^^w&7U7V=UeMJPdKE(^ZgVKyAVngQ}2$_V-Vm-=XFz-?t1v-Ww7)K~+A+*7~+ewt_tsEcQ55?xrQsiw~>QW`(UR4m0j*sM?NcXDN3BdG~dq*>~cB#{N9i>-<8s#J+niRuy_E=bo6+r*=tl9J&y&W5C*sr)9tyvia3rg^uNM1}!16WMlCnae&(f#NW#g2ee*+;Qe>S{X_m`KV3hdC2{#$8r-onfFlVZNDnu)i4atnyjlw<)LqO0Bz$ykY&jm2V-y1BBYfo={NrIE95mbJ$RRIL&X{-+qL(F~G$J2^`7xk*hgFF3biYSxa6}I)hP9$3T|BhdCoor@-oBoq=y%&%rYIP8<KiL4+U=)gy51v$EKNHV+A?4N6KV4+g~=!E0b^h=j>uD41;P2m@`SORH$JpA(v@L0=}<*vH4SXL7eFxULB<$1-RCcr=cY>S{7wNf5h>rYm>hZ!&yjpBZEs7sr_FGu)^PA;KpZ^XOWwkSQPsPf*=QUcun+&A<~>w*Xn$c8+$u#pJQ%NJDpP$NQ}{<+V90tLooh7m&qS{Q2=ONslCWR#pG*%LRF{O40B8FaB_40PgEY<rRghDbqRM|Mj2mzWLj`Z@+o}?N|T#`=8(c{)_it{qBdq{OR47|9JPue<=fr37Y=`6!&&o"""

PAGE = r"""<!DOCTYPE html>
<html lang="it">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>MappaLAN</title>
<link rel="icon" href="data:,">
<style>
:root{--bg:#eef1f3;--surface:#fbfcfc;--ink:#18222b;--soft:#5a6873;--line:#cbd3d9;--wire:#8d9ba6;--accent:#175fa8;
--up:#1c8f58;--down:#cf3329;--mute:#93a0aa;--warn:#c27608;--case:#26323c;--case-ink:#f1f5f7;--led-off:#5b6b78;--slot:#33424f;--block:#f2a52c;--stp:#9a5f00;--hit:#ffd500;--on-port:#fff;--gate:#1b5286;--spare:#5b7289;color-scheme:light}
:root[data-theme=dark]{--bg:#12181d;--surface:#1a2229;--ink:#e6ecf0;--soft:#97a6b1;--line:#303c46;--wire:#5d6d79;--accent:#74b3f0;
--up:#3fbf80;--down:#f0675d;--mute:#71808b;--warn:#e5a13b;--case:#2b3842;--case-ink:#eef3f6;--led-off:#5a6a76;--slot:#36454f;--block:#f2a52c;--stp:#f2b54c;--hit:#ffd500;--on-port:#0c1a13;--gate:#1f5c94;--spare:#4c6175;color-scheme:dark}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{display:grid;grid-template:auto auto 1fr/1fr 380px;background:var(--bg);color:var(--ink);font:14px/1.45 "Segoe UI",system-ui,-apple-system,Roboto,sans-serif}
button,input,select,textarea{font:inherit;color:inherit}
button{background:var(--surface);border:1px solid var(--line);border-radius:5px;padding:6px 12px;cursor:pointer;white-space:nowrap}
button:hover{border-color:var(--wire)}
button.main{background:var(--accent);border-color:var(--accent);color:var(--surface);font-weight:600}
button[aria-pressed=true]{border-color:var(--accent);color:var(--accent);font-weight:600}
:focus-visible{outline:2px solid var(--accent);outline-offset:1px}#map [data-id]:focus:not(:focus-visible){outline:none}
input,select,textarea{background:var(--bg);border:1px solid var(--line);border-radius:5px;padding:6px 9px;width:100%}
input[type=checkbox]{width:auto;margin:0 7px 0 0}
[hidden]{display:none!important}
header{grid-row:1;grid-column:1/-1;display:flex;flex-wrap:wrap;gap:8px;align-items:center;padding:9px 14px;background:var(--surface);border-bottom:1px solid var(--line)}
header h1{font-size:16px;margin:0 8px 0 0}
#find{position:relative;flex:1 1 200px;max-width:380px}
#hits{position:absolute;right:32px;top:7px;color:var(--soft);font-size:12px;pointer-events:none}
.counts{display:flex;gap:14px;margin-left:auto;color:var(--soft);font-variant-numeric:tabular-nums}
.dot{display:inline-block;width:9px;height:9px;border-radius:50%;margin-right:5px;background:var(--mute);flex:none}
.dot.block{background:var(--block)}.blk{color:var(--warn);font-weight:600}
#pop{position:absolute;z-index:5;width:300px;max-height:70%;overflow:auto;background:var(--surface);border:1px solid var(--wire);border-radius:7px;padding:12px;box-shadow:0 8px 24px #0003}#pop .px{float:right;border:0;background:none;font-size:18px;line-height:1;padding:2px 6px}#pop .pst{margin:6px 0 2px;display:flex;align-items:center}
#devs{position:absolute;z-index:4;width:380px;max-height:62%;display:flex;flex-direction:column;background:#fff;border:1px solid var(--wire);border-radius:7px;box-shadow:0 10px 30px #0004}:root[data-theme=dark] #devs{background:var(--surface)}
#devs .dh{display:flex;gap:8px;align-items:flex-start;padding:10px 8px 8px 12px;border-bottom:1px solid var(--line)}#devs .dh>div{flex:1;min-width:0;overflow-wrap:anywhere}#devs .dh button{border:0;background:none;font-size:18px;line-height:1;padding:2px 6px}#devs .df{margin:8px 12px 0;width:auto}
#devs .dl{overflow:auto;padding:4px 0 6px}.dv{display:flex;gap:8px;align-items:center;width:100%;border:0;border-radius:0;background:none;padding:4px 12px;text-align:left}.dv:hover,.dv[aria-current=true]{background:var(--bg)}.dv[aria-current=true]{box-shadow:inset 3px 0 var(--accent)}
.dv.hit,.dv.hit:hover{background:var(--hit);font-weight:600}.dv.hit,.dv.hit .dn,.dv.hit .dp,.dv.hit .ds{color:#1c1600}.dv.hit[aria-current=true]{box-shadow:inset 6px 0 var(--accent)}
.dv.mute .dn{color:var(--soft)}.dv.wire .dn{font-weight:600}.dv .dp{flex:none;width:58px;color:var(--soft);font-size:12px;overflow:hidden;text-overflow:ellipsis}.dv svg{flex:none}.dv .dn{flex:0 1 auto;min-width:0;overflow:hidden;text-overflow:ellipsis}.dv .ds{flex:1 1 0;min-width:0;color:var(--soft);font-size:12px;text-align:right;overflow:hidden;text-overflow:ellipsis}
.vlans{display:grid;grid-template-columns:auto 1fr;gap:6px 10px;margin:10px 0 4px;align-items:start}.vlans .wide{grid-column:1/-1;font-size:12px}.vk{color:var(--soft);padding-top:2px}.vv{display:flex;flex-wrap:wrap;gap:4px}.chip{background:var(--bg);border:1px solid var(--line);border-radius:4px;padding:1px 6px;font-size:13px}
#legend{position:absolute;right:12px;bottom:12px;display:flex;gap:12px;flex-wrap:wrap;padding:6px 10px;background:var(--surface);border:1px solid var(--line);border-radius:5px;font-size:12px;color:var(--soft)}#legend i{display:inline-block;width:9px;height:9px;border-radius:1px;margin-right:5px}#legend .dash{width:20px;height:0;border-top:2px dashed var(--warn);vertical-align:middle;border-radius:0}
.dot.up{background:var(--up)}.dot.down{background:var(--down)}
#bar{grid-row:2;grid-column:1/-1;display:flex;gap:12px;align-items:center;padding:7px 14px;border-bottom:1px solid var(--line);background:var(--surface)}
#bar.err{color:var(--down)}
progress{flex:1;max-width:320px;height:8px;accent-color:var(--accent)}
#stage{grid-row:3;grid-column:1;position:relative;overflow:hidden;min-width:0;min-height:0}
#map{width:100%;height:100%;display:block;cursor:grab;touch-action:none;user-select:none}
#map.pan{cursor:grabbing}
#big{position:absolute;inset:0;z-index:3;display:grid;place-items:center;overflow:auto;padding:16px 16px 60px;cursor:zoom-out}#big::before{content:"";position:absolute;inset:0;background:var(--bg);opacity:.8}
#big svg{position:relative;display:block;filter:drop-shadow(0 10px 28px #0006)}#big [data-port]{cursor:pointer}#big [data-port]:hover rect{stroke:var(--case-ink);stroke-width:2}
#tools{position:absolute;left:12px;bottom:12px;display:flex;flex-wrap:wrap;gap:6px}
#empty{position:absolute;inset:0;display:grid;place-content:center;padding:24px}
#empty div{max-width:460px}
#empty h2{font-size:20px;margin:0 0 6px}
#empty p{margin:0 0 16px;color:var(--soft)}
#empty button{margin:0 6px 6px 0}
aside{grid-row:3;grid-column:2;background:var(--surface);border-left:1px solid var(--line);display:flex;flex-direction:column;min-height:0;min-width:0}
nav{display:flex;border-bottom:1px solid var(--line)}
nav button{flex:1;border:0;border-bottom:2px solid transparent;border-radius:0;background:none;padding:10px 4px;color:var(--soft)}
nav button[aria-selected=true]{color:var(--ink);border-color:var(--accent);font-weight:600}
.tab{overflow:auto;flex:1;padding:14px}
h2{font-size:17px;margin:0;overflow-wrap:anywhere}
h3{font-size:13px;margin:20px 0 6px}
.sub{color:var(--soft)}
dl{display:grid;grid-template-columns:auto 1fr;gap:4px 14px;margin:12px 0}
dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere}
.acts{display:flex;flex-wrap:wrap;gap:6px;margin:12px 0}
.acts a{color:var(--accent);align-self:center}
label{display:block;margin:10px 0 3px;color:var(--soft)}
.many>div{display:flex;gap:6px;margin-bottom:6px}.many input{flex:1;min-width:0}.many button{width:34px;padding:6px 0;flex:none}.many select{width:82px;flex:none}
label.chk{color:var(--ink);display:flex;align-items:center}
table{border-collapse:collapse;width:100%;font-size:13px;font-variant-numeric:tabular-nums}
th{text-align:left;font-weight:600;color:var(--soft);position:sticky;top:-14px;background:var(--surface);padding:5px 6px 5px 0}
td{padding:5px 6px 5px 0;border-top:1px solid var(--line);vertical-align:top;overflow-wrap:anywhere}
tr.go{cursor:pointer}tr.go:hover td{background:var(--bg)}
.guess{border-top:1px solid var(--line);padding:8px 0}.guess ul{margin:4px 0;padding-left:18px;color:var(--soft)}.guess .acts{margin:6px 0 0}
.grp td{font-weight:600;background:var(--bg);padding-left:6px}
td .dot{margin-right:6px}
.num{text-align:right;white-space:nowrap}
.linkish{background:none;border:0;padding:0;color:var(--accent);text-align:left;white-space:normal}
.ev{display:flex;gap:8px;padding:7px 0;border-top:1px solid var(--line)}
.ev time{color:var(--soft);white-space:nowrap;font-size:12px;margin-top:1px}
.ev .dot{margin-top:6px}
.ev .dot.warn,.ev .dot.port,.ev .dot.move{background:var(--warn)}.ev .dot.new,.ev .dot.info{background:var(--accent)}
dialog{border:1px solid var(--line);border-radius:8px;background:var(--surface);color:var(--ink);width:min(540px,94vw);max-height:90vh;padding:20px}
dialog.wide{width:min(1000px,96vw)}.scroll{overflow:auto;max-height:56vh;border:1px solid var(--line);border-radius:5px;padding:0 10px}.scroll th{top:0}.scroll td{white-space:nowrap}.scroll td.wrap{white-space:normal}
.filters{display:grid;grid-template-columns:minmax(150px,1fr) 2fr;gap:8px;margin:10px 0}.pickrow{cursor:pointer}.mono{font-family:Consolas,ui-monospace,monospace}
#cList{max-height:44vh;overflow:auto;margin-top:12px}.cli{display:flex;gap:6px;margin-bottom:6px;align-items:center}.cli .go{flex:1;min-width:0;overflow-wrap:anywhere}.cli .go .sub{display:block}.cli input{flex:1;min-width:0}#bCli{max-width:220px;overflow:hidden;text-overflow:ellipsis;font-weight:600}
dialog::backdrop{background:#0b1116aa}
.two{display:grid;grid-template-columns:1fr 1fr;gap:0 12px}
.hint{font-size:12px;color:var(--soft);margin:4px 0 0}
pre{white-space:pre-wrap;overflow-wrap:anywhere;font:inherit;font-size:13px;background:var(--bg);border-radius:5px;padding:10px;margin:8px 0 0;user-select:text}
.foot{display:flex;gap:8px;justify-content:flex-end;margin-top:18px}
.bad{color:var(--down)}
details{margin-top:14px}summary{cursor:pointer;font-weight:600}
#menu{position:relative}
#menu>div{position:absolute;right:0;top:36px;background:var(--surface);border:1px solid var(--line);border-radius:6px;padding:5px;z-index:5;display:grid;box-shadow:0 6px 18px #0002}
#menu>div button{border:0;text-align:left}
svg text{font-family:"Segoe UI",system-ui,-apple-system,Roboto,sans-serif}
#moves{position:absolute;right:12px;top:12px;z-index:2;width:310px;max-height:min(46%,360px);display:flex;flex-direction:column;background:var(--surface);border:1px solid var(--line);border-radius:7px;box-shadow:0 4px 14px #0002}
#mvT{display:flex;justify-content:space-between;gap:8px;width:100%;border:0;background:none;padding:8px 12px;font-weight:600;text-align:left}#mvT b{color:var(--accent)}
#mvL{overflow:auto;padding:0 12px 6px}#mvL .ev{padding:6px 0}#mvL .ev .sub{font-size:12px;overflow-wrap:anywhere}#mvL .ev>div{min-width:0}#mvL p{margin:0 0 6px}
@media(max-width:1100px){#legend{bottom:auto;top:12px;right:auto;left:12px;max-width:calc(100% - 346px)}}
@media(max-width:800px){body{grid-template:auto auto minmax(0,1fr) minmax(0,42vh)/1fr}aside{grid-row:4;grid-column:1;border-left:0;border-top:1px solid var(--line)}.counts{margin-left:0}}
@media print{header,aside,#bar,#tools,#moves{display:none!important}body{display:block}#stage{height:100vh}#devs{display:none}}
</style>
</head>
<body>
<header>
 <h1 title="Versione 3.35">MappaLAN</h1>
 <button id="bCli" title="Profilo del cliente: rinomina o elimina" hidden></button>
 <button class="main" id="scan">Scansiona</button>
 <div id="find"><input id="q" type="search" placeholder="Cerca nome, IP, MAC, nota" aria-label="Cerca nella mappa"><span id="hits"></span></div>
 <button id="bPick">Switch</button>
 <button id="bTab">Tabella MAC</button>
 <button id="bSet">Impostazioni</button>
 <div id="menu"><button id="bExp" aria-expanded="false">Esporta</button><div hidden>
  <button data-x="csv">Dispositivi (CSV)</button><button data-x="mac">Tabella MAC (CSV)</button><button data-x="png">Mappa (PNG)</button><button data-x="svg">Mappa (SVG)</button><button data-x="print">Stampa</button><button data-x="help">Dati per assistenza</button></div></div>
 <button id="theme">Tema</button>
 <div class="counts" id="counts" role="status"></div>
</header>
<div id="bar" hidden></div>
<main id="stage">
 <svg id="map" xmlns="http://www.w3.org/2000/svg" role="group" aria-label="Mappa della rete"><g id="view"></g></svg>
 <div id="empty" hidden><div><h2>Nessuna mappa ancora</h2>
  <p>Prima cerco gli switch con SNMP funzionante, poi scegli tu quali usare. La mappa nasce solo dalle loro tabelle MAC.</p>
  <button class="main" id="eSet">Configura la rete</button><button id="ePick" hidden>Scegli gli switch</button></div></div>
 <div id="tools"><button id="fit">Adatta</button><button id="zin" aria-label="Ingrandisci">+</button><button id="zout" aria-label="Riduci">−</button>
  <button id="tHost" title="Mostra o nasconde i dispositivi di tutti gli switch" aria-pressed="false">Host</button><button id="tTraf" aria-pressed="false">Traffico</button><button id="tidy" hidden>Riordina</button></div>
 <section id="moves" aria-label="Cambi di porta" hidden><button id="mvT" aria-expanded="true" aria-controls="mvL"></button><div id="mvL"></div></section>
 <div id="big" role="dialog" aria-label="Switch ingrandito" hidden></div>
 <div id="pop" role="dialog" aria-label="VLAN della porta" hidden></div>
 <div id="devs" role="dialog" aria-label="Dispositivi dello switch" hidden></div>
 <div id="legend" hidden><span><i style="background:var(--up)"></i>collegata</span><span><i style="background:var(--led-off)"></i>libera</span><span><i style="background:var(--block)"></i>bloccata da STP</span><span><i style="background:var(--block);width:20px;height:3px;vertical-align:middle"></i>cavo bloccato da STP</span></div>
</main>
<aside>
 <nav role="tablist"><button role="tab" data-t="det" aria-selected="true">Dettagli</button><button role="tab" data-t="list" aria-selected="false">Dispositivi</button><button role="tab" data-t="ev" aria-selected="false">Eventi</button></nav>
 <div class="tab" id="det"></div><div class="tab" id="list" hidden></div><div class="tab" id="ev" hidden></div>
</aside>
<dialog id="dlg"><form method="dialog" id="fSet">
 <h2>Impostazioni</h2>
 <label for="s1">Indirizzi da analizzare</label><input type="hidden" name="ranges"><div class="many" id="mRanges"></div>
 <p class="hint">Una rete per riga, per esempio 192.168.1.0/24 o 10.0.0.10-50: con + ne aggiungi altre. Includi gli indirizzi di gestione degli switch, anche se stanno su un'altra rete.</p>
 <label for="s2">Community SNMP (sola lettura) e versione</label><input type="hidden" name="communities"><input type="hidden" name="version"><div class="many" id="mComm"></div>
 <p class="hint">Con più community, su ogni switch uso quella che funziona. Provo prima la versione scelta, poi l'altra.</p>
 <div class="two">
 <div><label for="s4">Controllo stato ogni (secondi)</label><input id="s4" name="interval" type="number" min="5" max="3600"></div>
 <div><label for="s5">Aggiorna la mappa ogni (minuti)</label><input id="s5" name="rescan" type="number" min="0" max="10080"></div></div>
 <p class="hint">Con 0 minuti l'aggiornamento resta manuale.</p>
 <label class="chk"><input type="checkbox" name="identify">Cerca l'IP degli switch con SNMP spento</label>
 <p class="hint">Apre la pagina iniziale e controlla alcune porte dei dispositivi sospetti, senza tentare accessi.</p>
 <details id="dg"><summary>Diagnosi di uno switch</summary>
 <label for="dIp">IP dello switch non riconosciuto</label><div style="display:flex;gap:8px"><input id="dIp" inputmode="decimal" placeholder="192.168.1.2"><button type="button" id="dGo">Controlla</button></div>
 <pre id="dOut" role="status" hidden></pre></details>
 <details><summary>Avvisi via email</summary>
 <label class="chk"><input type="checkbox" name="on">Avvisa quando un dispositivo sorvegliato cambia stato</label>
 <div class="two"><div><label for="m1">Server SMTP</label><input id="m1" name="host"></div><div><label for="m2">Porta</label><input id="m2" name="port" type="number"></div>
 <div><label for="m3">Sicurezza</label><select id="m3" name="tls"><option value="starttls">STARTTLS</option><option value="ssl">SSL/TLS</option><option value="none">Nessuna</option></select></div>
 <div><label for="m4">Utente</label><input id="m4" name="user" autocomplete="off"></div>
 <div><label for="m5">Password</label><input id="m5" name="smtp_password" type="password" autocomplete="new-password"></div>
 <div><label for="m6">Mittente</label><input id="m6" name="sender"></div></div>
 <label for="m7">Destinatario</label><input id="m7" name="to">
 <p class="hint">La password non viene salvata su disco: va reinserita a ogni avvio, oppure impostata nella variabile MAPPALAN_SMTP_PASSWORD.</p>
 <button type="button" id="mTest" style="margin-top:8px">Salva e invia una prova</button></details>
 <p id="sErr" role="alert"></p>
 <div class="foot"><button type="button" id="sNo">Annulla</button><button type="button" id="sOk">Salva</button><button type="button" class="main" id="sGo">Salva e cerca gli switch</button></div>
</form></dialog>
<dialog id="dCli" aria-labelledby="cT"><h2 id="cT">Profilo del cliente</h2>
 <p class="sub" id="cSub"></p>
 <div id="cList"></div>
 <form id="cNew" hidden><label for="cName">Nome del cliente</label><div style="display:flex;gap:8px"><input id="cName" maxlength="80" autocomplete="off"><button class="main">Crea</button></div></form>
 <p id="cErr" class="bad" role="alert"></p>
 <div class="foot"><button type="button" id="cNo" hidden>Chiudi</button></div></dialog>
<dialog id="dPick" class="wide" aria-labelledby="pT"><h2 id="pT">Switch trovati</h2>
 <p class="sub" id="pSub"></p>
 <div class="acts"><button type="button" id="pAll">Seleziona tutti</button><button type="button" id="pNone">Nessuno</button><button type="button" id="pAgain">Cerca di nuovo</button></div>
 <div class="scroll" id="pList"></div><p id="pErr" class="bad" role="alert"></p>
 <div class="foot"><button type="button" id="pNo">Chiudi</button><button type="button" class="main" id="pGo"></button></div></dialog>
<dialog id="dTab" class="wide" aria-labelledby="tT"><h2 id="tT">Tabella MAC</h2>
 <p class="sub" id="tSub"></p>
 <div class="filters"><select id="tSw" aria-label="Switch"></select><input id="tQ" type="search" placeholder="Filtra per MAC, porta, IP, nome, produttore" aria-label="Filtra la tabella"></div>
 <div class="scroll" id="tList"></div>
 <div class="foot"><button type="button" id="tCsv">Scarica CSV</button><button type="button" class="main" id="tNo">Chiudi</button></div></dialog>
<script>
"use strict";
const $=s=>document.querySelector(s),$$=s=>[...document.querySelectorAll(s)];
const NS="http://www.w3.org/2000/svg";
const KIND={switch:"Switch",router:"Router",ap:"Access point",phone:"Telefono",printer:"Stampante",host:"Host",hub:"Switch non gestito",cloud:"Posizione non determinata"};
const STATE={up:"Attivo",down:"Non risponde",mute:"Non risponde al ping"};
let S={rev:0,nodes:[],links:[],status:{},traffic:{},events:[],offsets:{},scan:{},oper:{}},N=new Map(),sel=null,hits=[],hitAt=-1;
let view={x:40,y:40,k:1},pos=new Map(),kids=new Map(),parent=new Map(),extra=[],bounds=null,fitted=false,dragging=false;
let store={get(k){try{return localStorage.getItem(k)}catch(e){return null}},set(k,v){try{localStorage.setItem(k,v)}catch(e){}}};
let showHosts=store.get("hosts")==="1",showTraffic=store.get("traffic")==="1",flip=new Set(); /* flip: apparati aperti o chiusi a mano, in deroga al pulsante Host */

function el(tag,props={},...kids){const e=document.createElement(tag);for(const[k,v]of Object.entries(props)){if(k==="on")for(const[a,b]of Object.entries(v))e.addEventListener(a,b);else if(k in e&&k!=="list")e[k]=v;else e.setAttribute(k,v)}e.append(...kids.filter(x=>x!=null&&x!==false));return e}
function sv(tag,at={},txt){const e=document.createElementNS(NS,tag);for(const k in at)if(at[k]!=null)e.setAttribute(k,at[k]);if(txt!=null)e.textContent=txt;return e}
async function api(cmd,d={}){const r=await fetch("/api/"+cmd,{method:"POST",headers:{"Content-Type":"application/json","X-MappaLAN":"1"},body:JSON.stringify(d)});const j=await r.json();if(!r.ok)throw Error(j.error||"Errore");await tick();return j}
function run(p){p.catch(e=>notice(e.message))}
let note="";function notice(m){note=m;bar();clearTimeout(notice.t);notice.t=setTimeout(()=>{note="";bar()},6000)}
const title=n=>n.label||n.name||n.ip||n.macs[0]||n.id;
const short=s=>String(s).replace(/Bridge-Aggregation/i,"BAGG").replace(/TenGigabitEthernet/i,"Te").replace(/TwentyFiveGigE/i,"Twe").replace(/TGigaEthernet/i,"Te").replace(/Giga(bit)?Ethernet/i,"Gi").replace(/FastEthernet/i,"Fa").replace(/Port-channel/i,"Po").replace(/^ethernet\s*/i,"Eth");
const cut=(s,n)=>s.length>n?s.slice(0,n-1)+"…":s;
const portOf=(n,i)=>n&&i!=null&&n.ports.find(p=>p.i===i);
const pname=(n,i)=>{const p=portOf(n,i);return p?short(p.name):i==null?"":String(i)};
const rate=b=>b>=1e9?(b/1e9).toFixed(1).replace(".",",")+" Gb/s":b>=1e6?(b/1e6).toFixed(b>=1e7?0:1).replace(".",",")+" Mb/s":b>=1e3?Math.round(b/1e3)+" kb/s":b+" b/s";
const when=t=>new Date(t*1000).toLocaleString("it-IT",{day:"2-digit",month:"2-digit",hour:"2-digit",minute:"2-digit"});
const st=id=>S.status[id]?.s||"none";
const col=id=>({up:"var(--up)",down:"var(--down)"}[st(id)]||"var(--mute)");
const physical=n=>n.ports.filter(p=>!p.logical&&[6,117,62,69].includes(p.type)&&!/vlan|loop|null|^lo$|^br|cpu/i.test(p.name));
/* Spanning Tree: conta solo su porte collegate, perché molti switch danno "blocking" anche a quelle libere */
const stpOf=(id,i)=>{const n=N.get(id);if(!n||i==null)return 0;const c=n.ports.filter(p=>p.i===i||p.lag===i).map(p=>S.stp?.[id]?.[p.i]).filter(Boolean);return c.includes(2)||c.includes(6)?2:c[0]||inLag(n,i)&&S.stp?.[id]?.[portOf(n,i).lag]||0};
/* porta dentro un'aggregazione, senza uno stato proprio: vale quello dell'aggregazione, che si segnala una volta sola */
const inLag=(n,i)=>{const p=portOf(n,i);return !!p?.lag&&p.lag!==i&&!S.stp?.[n.id]?.[i]};
const blockedPort=(id,i)=>{const p=portOf(N.get(id),i);return !!p&&operOf(id,p)===1&&stpOf(id,i)===2};
const blockedLink=l=>blockedPort(l.a,l.ap)||blockedPort(l.b,l.bp);
const operOf=(id,p)=>S.oper[id]?.[p.i]??p.oper;

/* ---------- mappa: disposizione ad albero, da sinistra a destra ---------- */
const mctx=document.createElement("canvas").getContext("2d");
const tw=(s,b)=>{mctx.font=(b?"600 ":"")+"13px 'Segoe UI',system-ui,-apple-system,Roboto,sans-serif";return mctx.measureText(s).width};
const isSw=n=>n.type==="switch"&&n.snmp;
const isGate=n=>!!n.gateway&&!isSw(n);        /* il gateway: un riquadro come gli switch gestiti, con un cavo per ogni sua porta */
const isBox=n=>isSw(n)||isGate(n);
/* Modulo o unità di appartenenza, ricavati dal nome della porta: A1, 1/A1, 1/24, Gi1/0/24, ge-0/0/1, "Unit: 1 Slot: 0 Port: 1" */
function portKey(name){const s=String(name).trim();let m;
 if(m=/unit\D*(\d+)\D+slot\D*(\d+)\D+port\D*(\d+)/i.exec(s))return{g:m[1],sub:m[2],n:+m[3],k:"tre"};
 if(m=/^(\d+)\/([A-Z])(\d+)$/.exec(s))return{g:m[1]+"/"+m[2],sub:"",n:+m[3],k:"lettera"};
 if(m=/(?:^|[^\d\/.])(\d+)\/(\d+)\/(\d+)(?:[:\/.]\d+)*$/.exec(s))return{g:m[1],sub:m[2],n:+m[3],k:"tre"};
 if(m=/(?:^|[^\d\/.])(\d+)\/(\d+)$/.exec(s))return{g:m[1],sub:"",n:+m[2],k:/^\d/.test(s)?"unita":"slot"};
 if(m=/^([A-Z])(\d+)$/.exec(s))return{g:m[1],sub:"",n:+m[2],k:"lettera"};
 return null}
const cmp=(a,b)=>String(a).localeCompare(String(b),"it",{numeric:true});
/* Posizione delle porte come sul frontale: numeri in ordine, dispari sopra e pari sotto; uplink, SFP e gestione staccati a destra */
function arrange(ports,two){const rank=s=>/mgmt|oobm|^ma$/.test(s)?9:/hundred|forty|qsfp|^hu$|^fo$/.test(s)?5:/twentyfive|sfp28|^twe$/.test(s)?4:/^ten|sfpplus|^te$|^xge?$|^xe-?$/.test(s)?3:/sfp/.test(s)?2:/combo/.test(s)?1:0;
 const L=ports.map(q=>{const name=String(q.p.name).trim(),num=q.n||+(/(\d+)\D*$/.exec(name)?.[1]??0),low=name.toLowerCase(),pre=(/^sfp28|^qsfp28/.exec(low)?.[0]||"")+low.replace(/[\d\/:.\s]+/g,"");return{...q,num,pre,rk:rank(/^sfp28|^qsfp28/.test(low)?pre:low.replace(/[\d\/:.\s]+/g,"")),b:0}});
 const by=new Map();for(const q of L){const k=q.sub+"|"+q.rk+"|"+q.pre;(by.get(k)||by.set(k,[]).get(k)).push(q)}
 /* 24 porte + 1..6 uplink, 48 + 1..6 uplink, 8 + 1 di gestione: le ultime formano un blocco a parte */
 for(const l of by.values()){const v=l.map(q=>q.num),hi=Math.max(...v),lo=Math.min(...v),cut=lo<=2?[48,24].find(c=>hi>c&&hi<=c+6)||(hi===9&&l.length===9?8:0):0;if(cut)l.forEach(q=>q.b=q.num>cut?1:0)}
 L.sort((x,y)=>cmp(x.sub,y.sub)||x.rk-y.rk||cmp(x.pre,y.pre)||x.b-y.b||x.num-y.num||cmp(x.p.name,y.p.name));
 let cx=0,i=0;while(i<L.length){let j=i;const a=L[i];while(j<L.length&&L[j].sub===a.sub&&L[j].rk===a.rk&&L[j].pre===a.pre&&L[j].b===a.b)j++;
  const S=L.slice(i,j),lo=S[0].num,hi=S[S.length-1].num,base=lo>0&&lo%2===0?lo-1:lo,dense=new Set(S.map(q=>q.num)).size===S.length&&hi-base+1<=S.length*1.6+1;let wide=0;
  S.forEach((q,k)=>{const o=dense?q.num-base:k;q.x=cx+(two?o>>1:o)*9;q.y=two?(o&1)*10:0;wide=Math.max(wide,q.x)});cx=wide+9+7;i=j}
 return{list:L,w:Math.max(0,cx-9)}}
/* {kind:"" | "stack" | "mod", groups:[{g,ports}]} */
function parts(n){if(n._parts)return n._parts;const ps=physical(n),by=new Map(),types={};
 for(const p of ps){const k=portKey(p.name)||{g:"",sub:"",n:0,k:""};if(k.k)types[k.k]=(types[k.k]||0)+1;(by.get(k.g)||by.set(k.g,[]).get(k.g)).push({p,...k})}
 const main=Object.keys(types).sort((a,b)=>types[b]-types[a])[0],named=[...by.keys()].filter(g=>g!=="");let kind="";
 if(named.length>1){const u=n.hw?.units?.length||0;kind=main==="lettera"?"mod":main==="unita"?"stack":u>1?"stack":u===1||main==="slot"?"mod":"stack"}
 let groups;if(!kind)groups=[{g:"",ports:ps.map(p=>({p,...(portKey(p.name)||{sub:"",n:0})}))}];
 else groups=[...by].sort((a,b)=>(a[0]==="")-(b[0]==="")||cmp(a[0],b[0])).map(([g,ports])=>({g,ports:ports.sort((a,b)=>cmp(a.sub,b.sub)||a.n-b.n)}));
 groups.forEach(g=>{g.two=!!kind||g.ports.length>8;const q=arrange(g.ports,g.two);g.ports=q.list;g.w=q.w});
 return n._parts={kind,groups,count:named.length}}
/* posto di una porta nell'ordine del frontale; le aggregazioni in fondo */
function portRank(n,i){if(!n||!isBox(n))return i;if(!n._rank){n._rank=new Map();let k=0;parts(n).groups.forEach(g=>g.ports.forEach(q=>n._rank.set(q.p.i,k++)))}return n._rank.get(i)??1e5+i}
const partName=(x,g)=>g===""?"Altre porte":(x.kind==="stack"?"Unità ":"Modulo ")+g;
const partsText=x=>{const g=x.groups.map(q=>q.g).filter(Boolean),u=new Set(g.map(q=>q.split("/")[0])).size,m=g.filter(q=>/[A-Z]$/.test(q)).length;
 return !x.kind?"":x.kind==="stack"||g.some(q=>q.includes("/"))&&u>1?`stack di ${u}`+(x.kind==="mod"?`, ${m} moduli`:""):`${m||x.count} moduli`};
/* disegno del frontale: un pannello per unità (in colonna) o per modulo (su due colonne) */
function plate(n){if(n._plate&&n._plate.t===title(n)&&!isGate(n))return n._plate;const x=parts(n),P=9,sub=[n.ip,isGate(n)?gateText(n):n.gateway?"gateway":"",partsText(x)].filter(Boolean).join(" · "),head=Math.max(150,tw(cut(title(n),30),1)+42,tw(sub)+24);
 const lw=x.kind?Math.max(...x.groups.map(g=>tw(g.g||"…",1)))+12:0,cols=x.kind==="mod"&&x.groups.length>2?2:1;
 const panels=x.groups.map(g=>({g:g.g,leds:g.ports.map(q=>({p:q.p,x:q.x,y:q.y})),w:g.w,two:g.two}));
 const pw=Math.max(...panels.map(q=>q.w),0)+(x.kind?lw+7:0),ph=x.kind?25:0;
 panels.forEach((q,i)=>{q.x=(x.kind?7:11)+(i%cols)*(pw+4);q.y=x.kind?43+Math.floor(i/cols)*(ph+4):45});
 const rows=Math.ceil(panels.length/cols),c=x.groups[0]?.ports.length||0;
 return n._plate={t:title(n),kind:x.kind,sub,lw,pw,ph,panels,w:Math.max(head,x.kind?cols*(pw+4)+10:pw+22),h:isGate(n)?46:x.kind?43+rows*(ph+4)+3:c?(c>8?74:64):46}}
const gateLinks=n=>S.links.filter(l=>l.a===n.id||l.b===n.id).length,gateText=n=>{const g=S.links.filter(l=>l.guess&&(l.a===n.id||l.b===n.id)).length,k=gateLinks(n)-g;return(k===1?"1 porta":k+" porte")+(g?" + "+g+(g===1?" probabile":" probabili"):"")};
/* IP probabili di uno switch non gestito, in forma breve per la mappa */
const guessText=n=>{const g=(n.type==="hub"&&n.guess||[]).filter(x=>x.ip),top=g.filter(x=>x.level!=="possibile"),u=top.length?top:g;return u.length?(u[0].level==="molto probabile"?"probabile ":"forse ")+u.slice(0,2).map(x=>x.ip).join(" o ")+(u.length>2?" +"+(u.length-2):""):""};
/* fumetto sopra lo switch: ogni porta bloccata da Spanning Tree e dove arriva */
const echo=(n,p)=>!!p?.peer&&p.peer.id===n.id&&p.peer.port===p.i;
function farOf(n,p){const e=p.peer,far=(o,i)=>cut(title(o),32)+(pname(o,i)?" ("+pname(o,i)+")":"");
 if(echo(n,p))return"possibile anello oltre questa porta";
 if(e?.through&&N.has(e.id)){const o=N.get(e.id);return cut(title(o),32)+(o.type==="hub"?"":" (porta non nota, Spanning Tree spento)")}
 if(e&&e.id===n.id)return"questo stesso switch"+(pname(n,e.port)?" ("+pname(n,e.port)+")":"")+": anello";
 const nb=neighbours(n.id).filter(x=>x.mine!=null&&(x.mine===p.i||x.mine===p.lag)&&N.has(x.o));
 if(e&&e.id&&N.has(e.id)){const k=nb.find(x=>x.o===e.id);return far(N.get(e.id),e.port??k?.his)}
 if(e)return"switch "+e.mac+(e.vendor?" "+cut(e.vendor,20):"");
 return nb.length?nb.map(x=>far(N.get(x.o),x.his)).join(", "):"altro capo non noto"}
const blockedOf=n=>n.ports.filter(p=>!p.logical&&!inLag(n,p.i)&&blockedPort(n.id,p.i)).sort((a,b)=>cmp(a.name,b.name));
function balloon(n){const all=blockedOf(n);if(!all.length)return null;const rows=all.map(p=>({i:p.i,lag:p.lag,port:short(p.name),to:" → "+farOf(n,p)})),head=all.length>1?all.length+" porte bloccate da STP":"1 porta bloccata da STP";
 return{rows,head,w:Math.max(tw(head,1),...rows.map(q=>tw(q.port+q.to,1)))*.93+20,h:(rows.length+1)*16+14}}
/* secondi percorsi non bloccati da questo lato: sotto lo switch, la propria porta e dove arriva */
function tagsOf(n){return extra.filter(l=>!l.gw).filter(l=>l.a===n.id&&!blockedPort(n.id,l.ap)||l.b===n.id&&!blockedPort(n.id,l.bp)).map(l=>{const me=l.a===n.id,mp=me?l.ap:l.bp,o=N.get(me?l.b:l.a),op=me?l.bp:l.ap;
  const port=pname(n,mp)||"porta non nota",far=pname(o,op),st=blockedPort(n.id,mp)?"bloccata da STP":blockedPort(o.id,op)?"bloccata all'altro capo":l.second?"secondo cavo, rete separata":stpOf(n.id,mp)===5&&stpOf(o.id,op)===5?"attiva, da verificare":"";
  return{l,port,to:" → "+cut(title(o),32)+(far?" ("+far+")":""),st,mp}}).sort((x,y)=>cmp(x.port,y.port))}
/* cavi bloccati da Spanning Tree: linee gialle, dalla porta bloccata allo switch dall'altra parte */
function stpLines(){const out=[];for(const[id,p]of pos){const n=N.get(id);if(!p.b)continue;
  for(const q of p.b.rows){const e=portOf(n,q.i)?.peer;if(!e||!e.id||!pos.has(e.id)||echo(n,portOf(n,q.i)))continue;
   out.push({a:id,b:e.id,i:q.i,e:e.port,port:q.port,far:pname(N.get(e.id),e.port)})}}
 return out}
const selfLoops=(n,b)=>b?b.rows.filter(q=>portOf(n,q.i)?.peer?.id===n.id&&!echo(n,portOf(n,q.i))).length:0;
const tagH=p=>p.tags?.length?p.tags.length*17+8:0;
/* ---- percorsi: fra due switch gestiti ogni cavo e' a se'; switch non gestiti e dispositivi restano sulla linea comune. Tutti i cavi stanno su una griglia comune: dove ne passa uno non ne passa
   un altro, si possono solo incrociare ad angolo retto. Mai dietro a uno switch, a un fumetto o a un gruppo di host. ---- */
let routeKey="",routeMemo=[],routeStep=0;
let cabled=new Set;const cable=id=>cabled.has(id);       /* true: cavo proprio; false: linea comune che si dirama */
function sortCables(){cabled=new Set;const box=[...pos.keys()].filter(k=>isBox(N.get(k))).map(outer);
 for(const id of pos.keys()){const pr=parent.get(id),q=pr&&pos.get(pr.id);if(!q||!isBox(N.get(id)))continue;if(isBox(N.get(pr.id))){cabled.add(id);continue}
  /* sotto a uno switch non gestito: linea comune, finche' spostandolo non finirebbe dietro a qualcosa */
  const p=pos.get(id),rx=q.x+q.w+RAIL,a=Math.min(q.cy,p.cy),b=Math.max(q.cy,p.cy);
  if(p.x<rx+20||box.some(o=>o.p!==p&&(rx>o.x-6&&rx<o.r+6&&b>o.T-6&&a<o.B+6||p.x>o.x-6&&rx<o.r+6&&p.cy>o.T-6&&p.cy<o.B+6)))cabled.add(id)}}
/* ingombro di uno switch con fumetto e scritte sotto */
function outer(id){const p=pos.get(id),n=N.get(id),h=isBox(n)?p.h/2:12,loop=isBox(n)&&selfLoops(n,p.b);return{p,loop,x:p.x,r:p.x+p.w,t:p.cy-h,b:p.cy+h,T:p.cy-h-(p.up||0),B:p.cy+h+(loop?p.dn-4:tagH(p))}}
const badge=id=>(kids.get(id)||[]).some(layout.host);
function obstacles(){const R=[];for(const[id,p]of pos){const n=N.get(id),pr=parent.get(id),q=pr&&pos.get(pr.id),o=outer(id),big=isBox(n);
  R.push([o.x-2,o.T,o.r+(big?2:(kids.get(id)||[]).length?22:8),o.B,id]);if(big&&badge(id))R.push([o.r-14,p.cy-8,o.r+14,p.cy+8,id]);
  if(q&&!cable(id)){const rx=q.x+q.w+RAIL;R.push([Math.min(rx,p.x)-2,p.cy-13,Math.max(rx,p.x)+2,p.cy+(big?2:12),id,big],[q.x+q.w,Math.min(q.cy,p.cy)-2,rx+2,Math.max(q.cy,p.cy)+2,id,big])}}
 return R}
/* chi si muove insieme a uno switch: i suoi dispositivi e gli switch non gestiti, non gli altri switch gestiti */
function crew(id,out=new Set){out.add(id);layout.vis(id).forEach(k=>{if(!isBox(N.get(k)))crew(k,out)});return out}
/* ---- cavi del gateway: tutti quelli verso lo stesso switch viaggiano in un fascio, vicini fra loro; escono stretti dallo switch, subito
   dopo si aprono, ognuno con scritta la sua porta, poi si richiudono e arrivano stretti al gateway ---- */
const RIB=5,ROW=17,LEAD=14;
function ribbons(items,R,g){const{c0,r0,W,H,G}=g,size=W*H,done=[],runs=[],by=new Map;
 for(const e of items){const ga=isGate(N.get(e.a)),gb=isGate(N.get(e.b));if(e.kind==="stp"||ga===gb)continue;const gw=ga?e.a:e.b,sw=ga?e.b:e.a,k=gw+"|"+sw,l=e.l,mp=l.a===sw?l.ap:l.bp;
  (by.get(k)||by.set(k,{gw,sw,L:[]}).get(k)).L.push({e,ga,mp,text:cut(pname(N.get(sw),mp),14)+(l.guess?"?":"")})}
 const groups=[...by.values()],hits=(L,x0,y0,x1,y1)=>L.some(r=>r[0]<x1&&r[2]>x0&&r[1]<y1&&r[3]>y0),free=(...z)=>!hits(R,...z),cell=(i,j)=>(j-r0)*W+i-c0;
 const boxOf=(p,q,w)=>[Math.min(p[0],q[0])-w,Math.min(p[1],q[1])-w,Math.max(p[0],q[0])+w,Math.max(p[1],q[1])+w];
 /* due gateway dalla stessa parte dello switch: un fascio si apre verso l'alto e l'altro verso il basso, cosi' stanno uno accanto all'altro */
 for(const q of groups){const c=pos.get(q.sw),dir=o=>Math.sign(pos.get(o.gw).x+pos.get(o.gw).w/2-c.x-c.w/2),m=groups.filter(o=>o.sw===q.sw&&dir(o)===dir(q)).sort((a,b)=>pos.get(a.gw).cy-pos.get(b.gw).cy),i=m.indexOf(q);q.lean=m.length<2?0:!i?-1:i===m.length-1?1:0}
 for(const q of groups.sort((a,b)=>!!N.get(a.gw).standby-!!N.get(b.gw).standby||b.L.length-a.L.length)){
  q.L.sort((a,b)=>portRank(N.get(q.sw),a.mp)-portRank(N.get(q.sw),b.mp));const k=q.L.length,mid=(k-1)/2,a=outer(q.sw),b=outer(q.gw);
  const rib=Math.max(4,Math.min(q.lean&&a.b-a.t<(k-1)*RIB*2+45?4:RIB,Math.min(a.b-a.t-14,b.r-b.x-30)/Math.max(1,k-1))),w=mid*rib,D=w+8,lab=Math.max(...q.L.map(t=>tw(t.text)*.86))+10,E=mid*(ROW-rib);
  /* i fasci gia' disegnati si possono solo incrociare ad angolo retto */
  const clash=(p,s)=>{const h=p[1]===s[1],z=boxOf(p,s,w+3);return runs.some(r=>r.o===h&&r.x0-r.w-4<z[2]&&r.x1+r.w+4>z[0]&&r.y0-r.w-4<z[3]&&r.y1+r.w+4>z[1])};
  const busy=z=>runs.some(r=>r.x0-r.w-6<z[2]&&r.x1+r.w+6>z[0]&&r.y0-r.w-2<z[3]&&r.y1+r.w+2>z[1]);   /* dove i cavi si aprono non passa nessun altro fascio */
  const span=(o,m)=>[o.t+m+4,o.b-m-4],[lo,hi]=span(a,w),[gl,gh]=span(b,w),gy=pos.get(q.gw).cy,ys=new Set;if(lo>hi)continue;
  for(let j=Math.ceil(lo/G);j*G<=hi;j++)ys.add(j*G);for(const y of[lo,(lo+hi)/2,hi,gy,gl,gh])if(y>=lo&&y<=hi)ys.add(y);
  /* dove aprirsi: a destra o a sinistra dello switch, il piu' vicino possibile */
  const R2=R.filter(r=>!(r[4]===q.sw&&r[0]===a.r-14&&r[2]===a.r+14)),starts=[],best0=q.lean<0?lo:q.lean>0?hi:Math.max(lo,Math.min(hi,gy));
  for(const e of E?[0,-E,E]:[0]){const mv=i=>e+(i-mid)*(ROW-rib),rank=i=>Math.abs(mv(i))<.1?0:mv(i)>0?k-1-i:i,nr=Math.max(...q.L.map((t,i)=>rank(i)))+1,open=LEAD+nr*RIB,FW=open+lab+nr*RIB;
   for(const d of[1,-1])for(const yt of ys){const sx=d>0?a.r:a.x,up=Math.min(-w,e-mid*ROW)-13,dn=Math.max(w,e+mid*ROW)+3;
    for(let t=0;t<=240;t+=20){const f0=sx+d*t,fx=f0+d*FW,ax=fx+d*(w+6),z=[Math.min(f0+d*3,fx),yt+up,Math.max(f0+d*3,fx),yt+dn],lead=[Math.min(sx+d*3,ax),yt-w-3,Math.max(sx+d*3,ax),yt+w+3];
     if(hits(R2,...lead)||clash([sx,yt],[ax,yt]))break;if(hits(R2,...z)||busy(z))continue;const over=!free(...lead)||!free(...z);
     starts.push({d,x:fx,ax,y:yt,sx,f0,e,mv,rank,nr,open,FW,z,c:t*1.5+Math.abs(yt-best0)*(q.lean?2:.4)+(over?80:0)+(!e?(q.lean?60:0):q.lean?(e*q.lean>0?0:90):30)});break}}}
  if(!starts.length)continue;
  let best=null,top0=1e9;
  /* gateway e switch uno di fronte all'altro: al massimo un gradino */
  if(gl<=gh)for(const s of starts){const gx=s.d>0?b.x:b.r,room=(gx-s.ax)*s.d-D,y=Math.max(gl,Math.min(gh,s.y)),c=s.c+(y===s.y?0:70+Math.abs(y-s.y));if(room<0||c>=top0)continue;
   for(let t=0;t<=room;t+=10){const x=s.ax+s.d*t,P=y===s.y?[[s.x,y],[gx,y]]:[[s.x,s.y],[x,s.y],[x,y],[gx,y]];
     if(P.every((p,i)=>{if(!i)return true;const o=P[i-1],z=boxOf(o,p,w+3),v=o[0]===p[0];if(!v){z[0]=Math.max(z[0],Math.min(s.x,gx)+3);z[2]=Math.min(z[2],Math.max(s.x,gx)-3)}return free(...z)&&!clash(o,p)})){best={s,P};top0=c;break}
     if(y===s.y)break}}
  if(!best){
   /* altrimenti si cerca la strada sulla griglia, larga quanto il fascio */
   const no=new Uint8Array(size),paint=(z,v)=>{for(let j=Math.max(r0,Math.ceil(z[1]/G));j<=Math.min(r0+H-1,Math.floor(z[3]/G));j++)for(let i=Math.max(c0,Math.ceil(z[0]/G));i<=Math.min(c0+W-1,Math.floor(z[2]/G));i++)no[cell(i,j)]|=v};
   for(const r of R)paint([r[0]-w-4,r[1]-w-4,r[2]+w+4,r[3]+w+4],4);for(const r of runs){const m=r.w+w+5;paint([r.x0-m,r.y0-m,r.x1+m,r.y1+m],r.o?1:2)}
   const goal=new Map,put=(i,j,d,x,y,c)=>{if(i<c0||j<r0||i>=c0+W||j>=r0+H)return;const n=cell(i,j);if(no[n]&(d<2?5:6))return;const z=[Math.min(i*G,x),Math.min(j*G,y),Math.max(i*G,x),Math.max(j*G,y)];
     if(d<2){z[1]-=w+3;z[3]+=w+3;d?z[0]+=3:z[2]-=3}else{z[0]-=w+3;z[2]+=w+3;d===2?z[3]-=3:z[1]+=3}if(free(...z)&&(!goal.has(n)||goal.get(n).c>c))goal.set(n,{d,x,y,c})};
   /* d: verso di arrivo; 0 destra, 1 sinistra, 2 giu', 3 su */
   const row=(j,y)=>{const c=Math.abs(y-(b.t+b.b)/2)*.3;put(Math.floor((b.x-D)/G),j,0,b.x,y,c);put(Math.ceil((b.r+D)/G),j,1,b.r,y,c)};if(gl<=gh){let some=false;for(let j=Math.ceil(gl/G);j*G<=gh;j++){some=true;row(j,j*G)}if(!some)row(Math.round((gl+gh)/2/G),(gl+gh)/2)}
   for(let i=Math.ceil((b.x+w+8)/G);i*G<=b.r-w-8;i++){const c=Math.abs(i*G-(b.x+b.r)/2)*.15;if(!b.p.b)put(i,Math.floor((b.t-D)/G),2,i*G,b.t,c);if(!b.loop){const y=b.b+tagH(b.p);put(i,Math.ceil((y+D)/G),3,i*G,y,c)}}
   const V=[[1,0],[-1,0],[0,1],[0,-1]],turn=Math.max(1,Math.ceil((2*w+6)/G)),cost=new Float32Array(size*4).fill(1e9),prev=new Int32Array(size*4).fill(-1),org=new Int16Array(size*4),heap=[];
   const est=(i,j)=>{const x=i*G,y=j*G;return(x<b.x-D?b.x-D-x:x>b.r+D?x-b.r-D:0)+(y<b.T-D?b.T-D-y:y>b.B+D?y-b.B-D:0)};
   const push=(f,n)=>{let i=heap.length;heap.push([f,n]);while(i){const u=i-1>>1;if(heap[u][0]<=f)break;heap[i]=heap[u];i=u}heap[i]=[f,n]},
    pop=()=>{const t=heap[0],z=heap.pop(),L=heap.length;if(L){let i=0;for(;;){let u=2*i+1;if(u>=L)break;if(u+1<L&&heap[u+1][0]<heap[u][0])u++;if(heap[u][0]>=z[0])break;heap[i]=heap[u];i=u}heap[i]=z}return t};
   const relax=(n,c,p,o)=>{if(c<cost[n]-.01){const z=starts[o].z,x=((n>>2)%W+c0)*G,y=(((n>>2)/W|0)+r0)*G;if(x>z[0]-w-4&&x<z[2]+w+4&&y>z[1]-w-4&&y<z[3]+w+4)return;cost[n]=c;prev[n]=p;org[n]=o;const q=n>>2;push(c+est(q%W+c0,(q/W|0)+r0),n)}},from=new Map;
   starts.forEach((s,o)=>{const i=s.d>0?Math.ceil(s.ax/G):Math.floor(s.ax/G),j=Math.round(s.y/G);if(i<c0||i>=c0+W||j<r0||j>=r0+H)return;const c=cell(i,j);if(no[c]&5)return;const n=c*4+(s.d>0?0:1);if(!from.has(n)||from.get(n).c>s.c){from.set(n,s);relax(n,s.c,-1,o)}})
   let top=1e9,end=-1;
   while(heap.length){const[f,n]=pop(),d=n&3,c=n>>2,co=cost[n];if(f>=top)break;if(f>co+est(c%W+c0,(c/W|0)+r0)+.05)continue;
    const z=goal.get(c);if(z&&(z.d^1)!==d){const t=co+z.c+(z.d===d?0:60);if(t<top){top=t;end=n}}
    for(let v=0;v<4;v++){if(v===(d^1))continue;let i=c%W+c0,j=(c/W|0)+r0,ok=true,t=v===d?0:60;const m=v===d?1:turn,bad=v<2?5:6;if(v!==d&&no[c])continue;
     for(let u=0;u<m&&ok;u++){i+=V[v][0];j+=V[v][1];if(i<c0||j<r0||i>=c0+W||j>=r0+H||no[cell(i,j)]&bad)ok=false;else t+=G+(no[cell(i,j)]?10:0)}
     if(ok)relax(cell(i,j)*4+v,co+t,n,org[n])}}
   if(end>=0){const z=goal.get(end>>2),P=[[z.x,z.y]];let n=end;for(;;){const c=n>>2;P.unshift([(c%W+c0)*G,((c/W|0)+r0)*G]);if(prev[n]<0)break;n=prev[n]}
    const s=from.get(n);P.unshift([s.x,P[0][1]]);
    let Q=P.filter((p,i)=>!i||p[0]!==P[i-1][0]||p[1]!==P[i-1][1]);Q=Q.filter((p,i)=>!i||i===Q.length-1||!(Q[i-1][0]===p[0]&&p[0]===Q[i+1][0]||Q[i-1][1]===p[1]&&p[1]===Q[i+1][1]));
    const z9=goal.get(end>>2),n9=Q.length;if(z9.d<2&&n9>2)Q[n9-1][1]=Q[n9-2][1]=z9.y;if(n9>2||Q[1][1]===s.y||z9.d>1||s.y>=gl&&s.y<=gh){Q[0][1]=Q[1][1]=s.y;best={s,P:Q}}}}
  if(!best)continue;                                    /* nessun posto per il fascio: si torna ai cavi singoli */
  const{s,P}=best,dir=P.slice(1).map((p,i)=>[Math.sign(p[0]-P[i][0]),Math.sign(p[1]-P[i][1])]);
  q.L.forEach((t,i)=>{const o=(i-mid)*rib*s.d,off=P.map((p,j)=>{let[x,y]=p;for(const v of new Set([dir[j-1],dir[j]]))if(v){x-=v[1]*o;y+=v[0]*o}return[x,y]});
   const y0=s.y+(i-mid)*rib,y=y0+s.mv(i),step=(s.rank(i)+.5)*RIB,line=[[s.sx,y0]];if(Math.abs(y-y0)>.1){const x1=s.f0+s.d*(LEAD+step),x2=s.x-s.d*step;line.push([x1,y0],[x1,y],[x2,y],[x2,y0])}line.push(...off.slice(1));
   const e=t.e,pts=t.ga?line.slice().reverse():line,wd=tw(t.text)*.86,lx=s.f0+s.d*(s.open+3);done.push({kind:e.kind,key:e.key,a:e.a,b:e.b,l:e.l,side:e.kind==="side",soft:false,G,cells:[],s:{x:pts[0][0],y:pts[0][1]},t:{x:pts[pts.length-1][0],y:pts[pts.length-1][1]},pts,
    tag:{text:t.text,x:s.d>0?lx:lx-wd,y:y-4,w:wd,sw:q.sw,mp:t.mp}})});
  R.push([...s.z,q.gw]);runs.push({o:true,x0:Math.min(s.sx,s.x),x1:Math.max(s.sx,s.x),y0:s.y,y1:s.y,w});
  P.slice(1).forEach((p,i)=>{const o=P[i];runs.push({o:o[1]===p[1],x0:Math.min(o[0],p[0]),x1:Math.max(o[0],p[0]),y0:Math.min(o[1],p[1]),y1:Math.max(o[1],p[1]),w})})}
 return{done,runs}}
function findRoutes(){sortCables();
 const items=[];for(const id of pos.keys())if(cable(id)){const pr=parent.get(id);items.push({kind:"tree",key:"t"+id,a:pr.id,b:id,l:pr.l})}
 for(const l of stpLines())if(l.a!==l.b)items.push({kind:"stp",key:"s"+l.a+"|"+l.i,a:l.a,b:l.b,l});
 for(const l of extra)if(pos.has(l.a)&&pos.has(l.b))items.push({kind:"side",key:"e"+[l.a,l.ap,l.b,l.bp],a:l.a,b:l.b,l});
 const key=JSON.stringify([!!dragging,[...pos].map(([k,p])=>[k,p.x|0,p.cy|0,p.w|0,p.h,p.up|0,tagH(p),badge(k),cable(k)]),items.map(e=>[e.key,e.a,e.b])]);if(key===routeKey){const l=new Map(items.map(e=>[e.key,e.l]));routeMemo.forEach(w=>w.l=l.get(w.key));return routeMemo} /* stessi percorsi, dati nuovi */
 if(!items.length){routeKey=key;return routeMemo=[]}
 const R=obstacles();let x0=1e9,x9=-1e9,y0=1e9,y9=-1e9;for(const[a,b,c,d]of R){x0=Math.min(x0,a);x9=Math.max(x9,c);y0=Math.min(y0,b);y9=Math.max(y9,d)}
 let G=8;const M=()=>8+Math.min(24,items.length);while(((x9-x0)/G+2*M())*((y9-y0)/G+2*M())>260000)G++;
 const c0=Math.floor(x0/G)-M(),r0=Math.floor(y0/G)-M(),W=Math.ceil(x9/G)+M()-c0+1,H=Math.ceil(y9/G)+M()-r0+1,size=W*H;
 const blk=new Uint8Array(size),near=new Uint8Array(size),X=c=>(c%W+c0)*G,Y=c=>((c/W|0)+r0)*G,cell=(i,j)=>(j-r0)*W+i-c0;
 const paint=(A,a,b,c,d)=>{for(let j=Math.max(r0,Math.ceil(b/G));j<=Math.min(r0+H-1,Math.floor(d/G));j++)for(let i=Math.max(c0,Math.ceil(a/G));i<=Math.min(c0+W-1,Math.floor(c/G));i++)A[cell(i,j)]=1};
 const bunch=ribbons(items,R,{c0,r0,W,H,G}),inRib=new Set(bunch.done.map(w=>w.key)),taken=new Uint8Array(size);for(let i=items.length;i--;)if(inRib.has(items[i].key))items.splice(i,1);
 for(const r of bunch.runs){const m=r.w+5,z=[Math.max(c0,Math.ceil((r.x0-m)/G)),Math.max(r0,Math.ceil((r.y0-m)/G)),Math.min(c0+W-1,Math.floor((r.x1+m)/G)),Math.min(r0+H-1,Math.floor((r.y1+m)/G))];
  for(let j=z[1];j<=z[3];j++)for(let i=z[0];i<=z[2];i++){const c=cell(i,j);taken[c]|=r.o?1:2;if(taken[c]===3)taken[c]=7}}
 for(const[a,b,c,d]of R){paint(blk,a-3,b-3,c+3,d+3);paint(near,a-12,b-12,c+12,d+12)}
 /* attacchi possibili sui quattro lati: decide il percorso, secondo dove sta l'altro switch */
 const memo=new Map,slots=(id,sides,bias)=>{const k=id+sides+bias;if(memo.has(k))return memo.get(k);const o=outer(id),out=[],add=(i,j,d,x,y,c)=>{const q=cell(i,j);if(!blk[q])out.push({q,d,x,y,c})},mid=(o.x+o.r)/2,cy=(o.t+o.b)/2,b=o.p.b;
  const e=o.b-o.t<30?3:7;
  for(let j=Math.ceil((o.t+e)/G);j*G<=o.b-e;j++){const c=Math.abs(j*G-cy)*.3;if(sides.includes("r"))add(Math.floor((o.r+5)/G)+1,j,0,o.r,j*G,c);if(sides.includes("l"))add(Math.ceil((o.x-5)/G)-1,j,0,o.x,j*G,c)}
  for(let i=Math.ceil((o.x+10)/G);i*G<=o.r-10;i++){const x=i*G,c=Math.abs(x-mid)*.15;
   if(sides.includes("t"))add(i,Math.ceil((o.T-3)/G)-1,1,x,b&&x<o.x+b.w-3?o.T:o.t,c+(b?6:0));
   if(sides.includes("b")&&!(o.loop&&x<o.x+o.p.w*.55+26))add(i,Math.floor((o.B+3)/G)+1,1,x,o.b+tagH(o.p),c+(b?bias:0))}
  memo.set(k,out);return out};
 /* anche i gialli e i blu cambiano lato; i grigi lasciano il bordo sotto agli switch con porte bloccate */
 for(const e of items){const w=e.kind==="tree"?40:0;e.from=slots(e.a,"rtbl",w);e.to=slots(e.b,"ltbr",w);
  const a=pos.get(e.a),b=pos.get(e.b);e.far=Math.abs(a.x+a.w/2-b.x-b.w/2)+Math.abs(a.cy-b.cy)+(e.kind==="tree"?0:e.kind==="stp"?1e6:2e6)}
 /* i cavi del gateway partono spesso tutti dallo stesso switch: distanziati, perche' si legga la porta di ciascuno */
 const gates=items.filter(e=>isGate(N.get(e.a))||isGate(N.get(e.b))),some=(L,k)=>{const V=L.filter(q=>q.d?((q.q%W+c0)*G)%(Math.ceil(30/G)*G)===0:(((q.q/W|0)+r0)*G)%(Math.ceil(15/G)*G)===0);return new Set(V.filter(q=>!q.d).map(q=>q.q)).size>=k?V:L};
 for(const e of gates){const k=gates.filter(x=>x.a===e.a&&x.b===e.b||x.a===e.b&&x.b===e.a).length;e.from=some(e.from,k);e.to=some(e.to,k)}
 items.sort((a,b)=>a.far-b.far);
 /* occ: 1 = ci passa un tratto orizzontale, 2 = verticale, 4 = angolo o attacco (nessun altro puo' toccarlo) */
 let occ=taken.slice();const cost=new Float32Array(size*2),mark=new Int32Array(size*2),prev=new Int32Array(size*2);let turnNo=0;const BEND=34,CROSS=16,step=[1,-1,W,-W];
 const search=(e,soft)=>{turnNo++;const goal=new Map(e.to.filter(s=>soft||!occ[s.q]).map(s=>[s.q,s]));if(!goal.size)return null;const o=outer(e.b),bx0=o.x-G*2,bx1=o.r+G*2,by0=o.T-G*2,by1=o.B+G*2;
  const est=c=>{const x=X(c),y=Y(c);return(x<bx0?bx0-x:x>bx1?x-bx1:0)+(y<by0?by0-y:y>by1?y-by1:0)};
  const hf=[],hn=[],push=(f,n)=>{let i=hf.length;hf.push(f);hn.push(n);while(i){const q=i-1>>1;if(hf[q]<=f)break;hf[i]=hf[q];hn[i]=hn[q];i=q}hf[i]=f;hn[i]=n},
   pop=()=>{const n=hn[0],f=hf.pop(),m=hn.pop(),L=hf.length;if(L){let i=0;for(;;){let k=2*i+1;if(k>=L)break;if(k+1<L&&hf[k+1]<hf[k])k++;if(hf[k]>=f)break;hf[i]=hf[k];hn[i]=hn[k];i=k}hf[i]=f;hn[i]=m}return n};
  const relax=(n,g,p)=>{if(mark[n]!==turnNo||g<cost[n]-.001){mark[n]=turnNo;cost[n]=g;prev[n]=p;push(g+est(n>>1),n)}};
  const start=new Map;for(const s of e.from)if(soft||!occ[s.q]){start.set(s.q,s);relax(s.q*2+s.d,s.c+(occ[s.q]?300:0),-1)}
  let best=Infinity,end=-1;
  while(hf.length){const top=hf[0],n=pop(),c=n>>1,d=n&1,g=cost[n];if(top>=best)break;if(top>g+est(c)+.01)continue;
   const s=goal.get(c);if(s&&s.d===d&&prev[n]!==-1&&g+s.c+(occ[c]?300:0)<best){best=g+s.c+(occ[c]?300:0);end=n}
   for(let k=0;k<4;k++){const a=k>>1;let w=g+G;if(a!==d){if(occ[c]){if(!soft)continue;w+=300}if(prev[n]===-1)continue;w+=BEND}
    const m=c+step[k];if(m<0||m>=size||a===0&&(m/W|0)!==(c/W|0)||blk[m])continue;
    const u=occ[m];if(u){if(u&4||u&(1<<a)){if(!soft)continue;w+=300}else w+=CROSS}
    if(near[m])w+=2;relax(m*2+a,w,n)}}
  if(end<0)return null;const cells=[];let n=end;for(;n>=0;n=prev[n])cells.push(n>>1);cells.reverse();return{cells,s:start.get(cells[0]),t:goal.get(cells[cells.length-1])}};
 const take=cs=>cs.forEach((c,k)=>{const a=cs[k-1],b=cs[k+1];occ[c]|=a===undefined||b===undefined||b-c!==c-a?4:Math.abs(b-c)===1?1:2});
 const tidy=P=>P.filter((q,k,A)=>!k||q[0]!==A[k-1][0]||q[1]!==A[k-1][1]).filter((q,k,A)=>!k||k===A.length-1||!(A[k-1][0]===q[0]&&q[0]===A[k+1][0]||A[k-1][1]===q[1]&&q[1]===A[k+1][1]));
 const made=(e,f,soft)=>({kind:e.kind,key:e.key,a:e.a,b:e.b,l:e.l,side:e.kind==="side",soft,G,cells:f.cells.map(c=>[X(c)/G,Y(c)/G]),s:f.s,t:f.t,pts:tidy([[f.s.x,f.s.y],...f.cells.map(c=>[X(c),Y(c)]),[f.t.x,f.t.y]])});
 /* nessun passaggio, per esempio con due switch uno sull'altro: un semplice gomito */
 const elbow=e=>{const a=outer(e.a),b=outer(e.b),ya=Math.round((a.t+a.b)/2),yb=Math.round((b.t+b.b)/2),right=b.x>a.r,xa=right?a.r:a.x,xb=b.x,xm=right?Math.round((xa+xb)/2):Math.min(xa,xb)-18;return{kind:e.kind,key:e.key,a:e.a,b:e.b,l:e.l,side:e.kind==="side",soft:true,cells:[],s:{x:xa,y:ya},t:{x:xb,y:yb},pts:[[xa,ya],[xm,ya],[xm,yb],[xb,yb]]}};
 let done=[];const clear=cs=>cs.every((c,k)=>{const a=cs[k-1],b=cs[k+1],u=taken[c];return!u||!(u&4||a===undefined||b===undefined||b-c!==c-a||u&(Math.abs(b-c)===1?1:2))});
 if(dragging&&routeStep===G){ /* mentre si trascina si rifanno solo i cavi dello switch in movimento e quelli su cui passa */
  const go=crew(dragging),old=new Map(routeMemo.map(r=>[r.key,r])),todo=[];
  for(const e of items){const r=old.get(e.key),cs=r&&(r.l=e.l,!r.soft)&&!go.has(e.a)&&!go.has(e.b)&&r.cells.map(([i,j])=>i>=c0&&i<c0+W&&j>=r0&&j<r0+H?cell(i,j):-1);if(cs&&cs.length&&cs.every(c=>c>=0&&!blk[c])&&clear(cs)){take(cs);done.push(r)}else todo.push(e)}
  for(const e of todo){let f=search(e,false),soft=!f;f=f||search(e,true);if(f)take(f.cells);done.push(f?made(e,f,soft):elbow(e))}
 }else{const first=new Set;let best=1e9;
  for(let round=0;round<5&&best;round++){occ=taken.slice();const out=[],bad=[];
   for(const e of[...items].sort((a,b)=>first.has(b.key)-first.has(a.key))){const f=search(e,false);if(f){take(f.cells);out.push(made(e,f,false))}else bad.push(e)}
   if(bad.length<best){best=bad.length;for(const e of bad){const f=search(e,true);if(f)take(f.cells);out.push(f?made(e,f,true):elbow(e))}done=out}
   bad.forEach(e=>first.add(e.key))}}
 routeStep=G;routeKey=key;return routeMemo=[...done,...bunch.done]}
/* scritte lungo i cavi: vicino al proprio capo, dove non coprono altre scritte, cavi o switch */
function labeller(R,ways){const put=[],hit=(a,b)=>a[0]<b[2]&&b[0]<a[2]&&a[1]<b[3]&&b[1]<a[3],segs=[];
 for(const w of ways)for(let k=1;k<w.pts.length;k++){const[p,q]=[w.pts[k-1],w.pts[k]];segs.push([Math.min(p[0],q[0])-1,Math.min(p[1],q[1])-1,Math.max(p[0],q[0])+1,Math.max(p[1],q[1])+1])}
 return{put,place(P,text,far=1){const w=tw(text)*.86+2,all=[];let run=0,len=0;for(let k=1;k<P.length;k++)len+=Math.abs(P[k][0]-P[k-1][0])+Math.abs(P[k][1]-P[k-1][1]);const lim=Math.max(60,Math.min(420,len*far));
  for(let k=1;k<P.length&&run<lim;k++){const[a,b]=[P[k-1],P[k]],L=Math.abs(b[0]-a[0])+Math.abs(b[1]-a[1]),h=a[1]===b[1],s=Math.sign(h?b[0]-a[0]:b[1]-a[1]);
   for(let t=h?5:12;t<=(h?L-w-1:L-2)&&run+t<lim;t+=6){if(h){const x=s>0?a[0]+t:a[0]-t-w;all.push([x,a[1]-4],[x,a[1]+12])}else{const y=a[1]+s*t+(s>0?0:8);all.push([a[0]+5,y],[a[0]-5-w,y])}}run+=L}
  const e=P[0],box=[e[0]-460,e[1]-460,e[0]+460,e[1]+460],near=R.filter(r=>hit(r,box)),sg=segs.filter(r=>hit(r,box));
  for(const strict of[true,false])for(const[x,y]of all){const q=[x-1,y-9,x+w+1,y+2];if(put.some(o=>hit(o,q))||near.some(o=>hit(o,q))||strict&&sg.some(o=>hit(o,q)))continue;put.push(q);return[x,y]}
  return null}}}
const squarePath=P=>"M"+P.map(q=>q.join(" ")).join("L");
const hot=(id,i)=>isBox(N.get(id))&&i!=null?{"data-port":id+"|"+i,style:"cursor:pointer;pointer-events:all"}:{};
function drawStp(g,labels){const put=[],M=(x,y,t,id,i)=>{const w=t.length*6.6+4;while(put.some(q=>Math.abs(q.y-y)<11&&x<q.x+q.w&&q.x<x+w))y+=12;put.push({x,y,w});labels.append(sv("text",{x,y,...hot(id,i),"font-size":11,"font-weight":600,fill:"var(--stp)",stroke:"var(--bg)","stroke-width":4,"paint-order":"stroke","stroke-linejoin":"round","data-stp-label":1},t))};
 const at={fill:"none",stroke:"var(--block)","stroke-width":2.6,"data-stp":1},loops={};
 for(const l of stpLines())if(l.a===l.b){const a=pos.get(l.a),ya=a.cy+a.h/2,i=loops[l.a]=(loops[l.a]??-1)+1,x=a.x+22+i*9,w=a.w*.5-i*18,d=16+i*13;g.append(sv("path",{...at,"data-self":1,d:`M${x} ${ya-2}v${d+2}h${w}v${-(d+2)}`}));M(x+w+6,ya+d+2,l.port+" ↔ "+(l.far||"?"),l.a,l.i)}
 for(const q of findRoutes())if(q.kind==="stp")g.append(sv("path",{...at,d:squarePath(q.pts),"data-from":q.l.a,"data-to":q.l.b,"data-cable":q.key}));
 return put}
function size(n){
 if(isBox(n)){const q=plate(n),b=balloon(n);const tags=tagsOf(n),tx=tags.map(t=>tw(t.port+t.to+(t.st?" · "+t.st:""),1)*.93+20);return{w:Math.max(q.w,b?b.w:0,...tx),h:q.h,up:b?b.h+1:0,b,tags,dn:(tags.length?tags.length*17+8:0)+(b?Math.max(24+b.rows.length*6,selfLoops(n,b)*13+16):0)}}
 return{w:30+tw(cut(title(n),34),n.type!=="host")+(n.ip&&n.ip!==title(n)?tw(n.ip)+10:0)+(guessText(n)?tw(guessText(n))+12:0),h:showTraffic?36:24}}
const GAP=190,RAIL=26;
function layout(){
 N=new Map(S.nodes.map(n=>[n.id,n]));N.delete("?");
 const adj=new Map();S.nodes.forEach(n=>adj.set(n.id,[]));
 S.links.forEach(l=>{if(N.has(l.a)&&N.has(l.b)){adj.get(l.a).push([l.b,l,l.ap,l.bp]);adj.get(l.b).push([l.a,l,l.bp,l.ap])}});
 const own=id=>{const n=N.get(id);return n&&isSw(n)&&n.inside&&!n.stale};
 kids=new Map();parent=new Map();pos=new Map();const used=new Set(),roots=[];
 const net=n=>n.type!=="host"&&n.type!=="printer"&&n.type!=="phone";
 const order=[S.root,...S.nodes.filter(isBox).map(n=>n.id),...S.nodes.filter(n=>net(n)&&adj.get(n.id).length).map(n=>n.id),...S.nodes.filter(n=>adj.get(n.id).length).map(n=>n.id)].filter(x=>N.has(x));
 const seen=new Set();
 for(const r of order){if(seen.has(r))continue;seen.add(r);roots.push(r);const q=[r];
  /* i secondi cavi di una rete separata non fanno mai parte dell'albero, se c'e' quello principale */
  /* prima l'ossatura certa e non bloccata fra switch gestiti, poi il resto, per ultime le posizioni solo probabili */
  for(const ok of[l=>!l.approx&&own(l.a)&&own(l.b)&&!blockedLink(l)&&!l.second,l=>!l.approx&&!blockedLink(l)&&!l.second,l=>!l.approx&&!l.second,()=>true])for(const x of q)for(const[y,l,xp,yp]of adj.get(x)){if(seen.has(y)||!ok(l))continue;seen.add(y);used.add(l);parent.set(y,{id:x,l,pp:xp,cp:yp});(kids.get(x)||kids.set(x,[]).get(x)).push(y);q.push(y)}}
 const lost=S.nodes.filter(n=>!seen.has(n.id));
 if(lost.length){N.set("?",{id:"?",type:"cloud",name:"Posizione non determinata",ip:"",macs:[],ips:[],ports:[],descr:"Rispondono, ma nessuno switch SNMP indica la porta a cui sono collegati."});
  roots.push("?");kids.set("?",lost.map(n=>n.id));lost.forEach(n=>parent.set(n.id,{id:"?",l:{approx:true},pp:null,cp:null}))}
 /* curve tratteggiate: solo fra switch gestiti che stanno negli indirizzi scelti */
 extra=S.links.filter(l=>!used.has(l)&&!l.approx&&(l.gw||own(l.a)&&own(l.b)));
 const deg=(x)=>{const p=parent.get(x);return p&&p.pp!=null?portRank(N.get(p.id),p.pp):1e9};
 kids.forEach((a,k)=>{a.sort((x,y)=>deg(x)-deg(y)||title(N.get(x)).localeCompare(title(N.get(y)),"it",{numeric:true}));});
 const leaf=id=>!kids.get(id)?.length&&!net(N.get(id));
 /* comprimere nasconde solo i dispositivi finali: uno switch resta sempre visibile */
 const vis=id=>(kids.get(id)||[]).filter(k=>isOpen(id)||!hostOnly(k));
 /* uno switch segue il pulsante Host; cio' che gli sta sotto (switch non gestiti, access point) si apre insieme a lui */
 const isOpen=id=>(hostOnly(id)||showHosts)!==flip.has(id);
 const memo=new Map();function hostOnly(id){if(memo.has(id))return memo.get(id);const n=N.get(id);const r=(leaf(id)||["host","printer","phone","ap","hub"].includes(n.type))&&(kids.get(id)||[]).every(hostOnly);memo.set(id,r);return r}
 /* dispositivi e switch non gestiti stanno al centro, sulla linea comune; gli switch gestiti meta' sopra e meta' sotto */
 kids.forEach((a,k)=>{const h=a.filter(x=>!isBox(N.get(x))),w=a.filter(x=>isBox(N.get(x))),m=Math.ceil(w.length/2);if(h.length&&w.length)kids.set(k,[...w.slice(0,m),...h,...w.slice(m)])});
 layout.vis=vis;layout.host=hostOnly;layout.open=isOpen;layout.full=()=>[...kids].every(([id,ks])=>isOpen(id)||!ks.some(hostOnly));$("#tHost").setAttribute("aria-pressed",layout.full());let y=0;
 /* il gateway collegato alla radice, e sotto quello in stand-by, stanno alla sua sinistra; gli altri switch a destra */
 const left=id=>roots.includes(id)?(kids.get(id)||[]).filter(k=>isGate(N.get(k))&&!kids.get(k)?.length).sort((a,b)=>!!N.get(a).standby-!!N.get(b).standby):[];
 const place=(id,x)=>{const s=size(N.get(id)),lk=left(id),ks=vis(id).filter(k=>!lk.includes(k)),top=y+(s.up||0),stack=lk.reduce((t,k)=>t+size(N.get(k)).h+30,-30),crowd=lk.map((k,i)=>{const n=gateLinks(N.get(k)),h=size(N.get(k)).h;return(n-1)*RIB+8<=h?0:(lk.length>1?s.h/2+12:(n-1)*RIB/2+18)*(i?1:-1)}),
   tall=Math.max(stack,...lk.map((k,i)=>crowd[i]&&2*(Math.abs(crowd[i])+size(N.get(k)).h))),H=Math.max(s.h,tall);let cy;
  if(!ks.length){y=top;cy=y+H/2;y+=H+(s.dn||0)+(s.h>30?26:2)}
  else{ks.forEach(k=>place(k,x+s.w+GAP));const hk=ks.filter(k=>!isBox(N.get(k))),mid=hk.length?hk:ks,a=pos.get(mid[0]),b=pos.get(mid[mid.length-1]);cy=(a.cy+b.cy)/2;
   if(cy-H/2<top){const d=top-(cy-H/2);ks.forEach(k=>shift(k,0,d));y+=d;cy+=d}
   y=Math.max(y,cy+H/2+(s.dn||0)+10)+(s.h>30?18:4)}
  pos.set(id,{x,cy,...s});let gy=cy-stack/2;const gw=Math.max(...lk.map(k=>size(N.get(k)).w)),gap=Math.max(GAP,...lk.map(k=>gateLinks(N.get(k))*(lk.length>1?12.5:7.5)+130));/* con tanti cavi il gateway sta piu' in alto o piu' in basso dello switch, e il fascio gli arriva da sotto o da sopra */
  lk.forEach((k,i)=>{const z=size(N.get(k)),c=crowd[i];pos.set(k,{x:x-gap-gw,cy:c?cy+c+Math.sign(c)*z.h/2:gy+z.h/2,...z});gy+=z.h+30})};
 roots.forEach(r=>{place(r,0);y+=24});
 for(const r of roots)walk(r,0,0,0,0);
 /* spostamenti: [x, y] di uno switch con i suoi dispositivi; terzo e quarto numero (o i soli due, nelle mappe vecchie) valgono per tutto il ramo */
 function walk(id,bx,by,x,y){const[a,b,c,d]=shiftOf(id),p=pos.get(id);if(!p)return;bx+=c;by+=d;x+=a;y+=b;p.x+=bx+x;p.cy+=by+y;vis(id).forEach(k=>isBox(N.get(k))?walk(k,bx,by,0,0):walk(k,bx,by,x,y))}
 $("#tidy").hidden=!Object.keys(S.offsets).length;
}
const shiftOf=id=>{const o=S.offsets[id]||[0,0,0,0];return o.length===4?o:[0,0,o[0],o[1]]};
/* Chi ha sistemato gli switch a mano li ritrova dove li ha messi anche se se ne aggiunge o toglie uno, o se cambia la radice: gli
   spostamenti valgono rispetto alla disposizione automatica, quindi quando questa cambia si ricalcolano (il primo numero di shape
   aumenta quando cambia il modo di disporli). held: dove stanno ora */
let held=null,heldSent="";
const shape=()=>JSON.stringify([2,S.root,[...N.values()].filter(isBox).map(n=>{const p=parent.get(n.id);return[n.id,p?.id||"",p?.pp??""]}).sort((a,b)=>a[0]<b[0]?-1:1)]);
function keep(){
 if(!Object.keys(S.offsets).length){held=null;heldSent="";S.anchor={};return}
 const sig=shape(),old=held?.cid===S.cid?held:S.anchor?.at?S.anchor:null,map={};
 if(old&&old.sig!==sig){const v=[showHosts,flip];showHosts=old.hosts;flip=new Set(old.flip);layout();
  const put=(id,x,cy)=>{const p=pos.get(id),o=shiftOf(id);S.offsets[id]=map[id]=[o[0]+x-p.x,o[1]+cy-p.cy,o[2],o[3]].map(Math.round)},was=new Set(old.on),boxes=[...N.values()].filter(n=>isBox(n)&&pos.has(n.id)).map(n=>n.id),depth=id=>{let k=0;for(let p=parent.get(id);p;p=parent.get(p.id))k++;return k};
  for(const id of boxes)if(was.has(id)&&old.at[id])put(id,...old.at[id]);
  layout();
  /* i nuovi: dove stavano, se erano gia' stati sulla mappa, altrimenti accanto allo switch a cui sono collegati; poi nel posto libero piu' vicino */
  for(const id of boxes.filter(k=>!was.has(k)).sort((a,b)=>depth(a)-depth(b))){let p=parent.get(id);while(p&&!isBox(N.get(p.id)))p=parent.get(p.id);const q=p&&pos.get(p.id),s=pos.get(id);
   if(old.at[id])put(id,...old.at[id]);else if(q)put(id,q.x+q.w+GAP,q.cy);else put(id,s.x,s.cy);
   layout();const d=settle(id),t=pos.get(id);if(d[0]||d[1]){put(id,t.x+d[0],t.cy+d[1]);layout()}}
  [showHosts,flip]=v;layout()}
 const at={...old?.at},on=[];for(const[id,p]of pos)if(isBox(N.get(id))){const w=at[id];if(!w||Math.abs(w[0]-p.x)>1.5||Math.abs(w[1]-p.cy)>1.5)at[id]=[Math.round(p.x),Math.round(p.cy)];on.push(id)} /* scarti di arrotondamento: non si sommano */
 held={cid:S.cid,sig,hosts:showHosts,flip:[...flip],on,at};const t=JSON.stringify(held);
 if(t!==heldSent||Object.keys(map).length){heldSent=t;run(api("offsets",{map,anchor:held}))}}
function shift(id,dx,dy){const p=pos.get(id);if(!p)return;p.x+=dx;p.cy+=dy;layout.vis(id).forEach(k=>shift(k,dx,dy))}
const ICON={host:"M2 3h12v8H2zM6 13h4",printer:"M4 6V2h8v4M2 6h12v6H2zM5 10h6v4H5z",phone:"M5 1h6v14H5zM7 12.5h2",router:"M8 1.5a6.5 6.5 0 1 0 .01 0M4.5 8h7M8 4.5v7",ap:"M8 9v5M5 7a4 4 0 0 1 6 0M2.5 4.5a8 8 0 0 1 11 0",hub:"M1.5 5h13v6h-13zM4 8h1M7.5 8h1M11 8h1",switch:"M1.5 5h13v6h-13zM4 8h1M7.5 8h1M11 8h1",cloud:"M8 1.5a6.5 6.5 0 1 0 .01 0M6 6.2c0-2.6 4-2.6 4 0 0 1.6-2 1.6-2 3M8 11.4v.4"};
function traf(l,from){const e=[[l.a,l.ap],[l.b,l.bp]];if(from===l.b)e.reverse();for(const[i,p]of e){if(p==null)continue;const t=S.traffic[i+"|"+p];if(t)return{t:from&&i!==from?[t[1],t[0]]:t,p:portOf(N.get(i),p)}}}
function wireStyle(l,down,from){const o={c:down?"var(--down)":"var(--wire)",w:1.4};if(showTraffic&&l.via){const t=traf(l,from);if(t){const m=Math.max(t.t[0],t.t[1]),u=t.p?.speed?m/t.p.speed:0;o.w=m<1e6?1.4:m<1e7?2.2:m<1e8?3.4:5;if(!down)o.c=u>.8?"var(--down)":u>.5?"var(--warn)":m>=1e6?"var(--accent)":"var(--wire)";o.t=t}}return o}
function draw(){
 const g=$("#view"),act=document.activeElement?.closest?.("[data-id]"),focus=act?.matches(":focus-visible")?act.dataset.id:null;g.replaceChildren();const W=sv("g"),L=sv("g"),X=sv("g"),T=sv("g",{"pointer-events":"none"});const Y=sv("g"),YL=sv("g",{"pointer-events":"none"});const C=sv("g");g.append(Y,C,W,X,L,T,YL);const ways=findRoutes(),lab=labeller(obstacles(),ways);lab.put.push(...drawStp(Y,YL).map(q=>[q.x,q.y-10,q.x+q.w,q.y+2]));
 /* ricerca: chi e' trovato ha un alone giallo, tutto il resto si schiarisce; se e' nascosto, lo indica il suo switch */
 const hs=new Set(hits),holds=new Map;for(const h of hits)if(!pos.has(h)){let k=h;while(k&&!pos.has(k))k=parent.get(k)?.id;if(k)holds.set(k,(holds.get(k)||0)+1)}
 const faint=hs.size?.4:1;if(hs.size)for(const e of[Y,C,W,X,T,YL])e.setAttribute("opacity",faint);
 for(const[id,p]of pos){const pr=parent.get(id);if(pr&&pos.has(pr.id)&&!cable(id)){const q=pos.get(pr.id),x1=q.x+q.w,x2=p.x,rx=x1+RAIL,s=wireStyle(pr.l,st(id)==="down",pr.id);
   W.append(sv("path",{d:`M${x1} ${q.cy}H${rx}V${p.cy}H${x2}`,fill:"none",stroke:s.c,"stroke-width":s.w,"stroke-dasharray":pr.l.approx?"3 4":null}));
   if(blockedLink(pr.l)&&isBox(N.get(id)))W.append(sv("text",{x:rx+7,y:p.cy+13,"font-size":10.5,fill:"var(--warn)"},"bloccato da STP"));
   const a=pname(N.get(pr.id),pr.pp),b=isBox(N.get(id))?pname(N.get(id),pr.cp):"";
   const halo={stroke:"var(--bg)","stroke-width":4,"paint-order":"stroke","stroke-linejoin":"round"};
   if(a)W.append(sv("text",{x:rx+7,y:p.cy-4,"font-size":11,fill:"var(--soft)",...halo,...hot(pr.id,pr.pp)},cut(a,12)));
   if(b)W.append(sv("text",{x:x2-7,y:p.cy-4,"font-size":11,fill:"var(--soft)","text-anchor":"end",...halo,...hot(id,pr.cp)},cut(b,12)));
   if(s.t&&Math.max(s.t.t[0],s.t.t[1])>=1000)W.append(sv("text",{x:rx+7,y:p.cy+13,"font-size":10.5,fill:"var(--ink)"},"↓"+rate(s.t.t[0])+" ↑"+rate(s.t.t[1])))}
  const e=nodeG(id,p,hs.has(id),holds.get(id)||0);if(hs.size&&!hs.has(id)&&!holds.has(id)&&id!==sel)e.setAttribute("opacity",faint);L.append(e)}
 /* un cavo per ogni switch gestito, con la porta scritta vicino a ciascun capo */
 const halo={stroke:"var(--bg)","stroke-width":4,"paint-order":"stroke","stroke-linejoin":"round","font-size":11},write=(P,t,at,far)=>{const q=t&&lab.place(P,t,far);if(q)W.append(sv("text",{x:q[0],y:q[1],...halo,...at},t))};
 /* gialli e blu: la porta vicino a ciascun capo, dovunque sia attaccato */
 const ends=(w,A,ai,B,bi,at,k)=>{for(const[P,t,id,i]of[[w.pts,A,w.a,ai],[[...w.pts].reverse(),B,w.b,bi]]){const q=t&&lab.place(P,t,.6);if(q)YL.append(sv("text",{x:q[0],y:q[1],...halo,"font-weight":600,...at,...hot(id,i),[k]:1},t))}};
 /* gateway: la porta dello switch e' scritta sul cavo, accanto allo switch */
 for(const w of ways)if(w.tag){const g=w.tag;lab.put.push([g.x-1,g.y-9,g.x+g.w+1,g.y+2]);YL.append(sv("text",{x:g.x,y:g.y,...halo,fill:"var(--soft)",...hot(g.sw,g.mp),"data-gate-label":1},g.text))}
 /* se il fascio non ci sta, cavi singoli: anche qui il nome sta dalla parte dello switch */
 for(const w of ways)if(!w.tag&&w.kind!=="stp"&&isGate(N.get(w.a))!==isGate(N.get(w.b))){const ga=isGate(N.get(w.a)),sw=ga?w.b:w.a,mp=w.l.a===sw?w.l.ap:w.l.bp,t=pname(N.get(sw),mp),q=t&&lab.place(ga?[...w.pts].reverse():w.pts,t+(w.l.guess?"?":""),.8);w.said=true;
  if(q)YL.append(sv("text",{x:q[0],y:q[1],...halo,fill:"var(--soft)",...hot(sw,mp),"data-gate-label":1},t+(w.l.guess?"?":"")))}
 for(const w of ways){const l=w.l;if(w.tag||w.said)continue;if(w.kind==="stp")ends(w,l.port,l.i,l.far,l.e,{fill:"var(--stp)"},"data-stp-label");
  else if(w.side)ends(w,pname(N.get(l.a),l.ap)+(l.guess?"?":""),l.ap,pname(N.get(l.b),l.bp),l.bp,{fill:l.gw?"var(--soft)":l.second?"var(--accent)":"var(--warn)",...(l.gw?{"font-weight":400}:{})},"data-side-label")}
 const tree=ways.filter(w=>w.kind==="tree").map(w=>({w,A:pname(N.get(w.a),parent.get(w.b).pp),B:pname(N.get(w.b),parent.get(w.b).cp),R:[...w.pts].reverse()}));
 for(const{w,A,B}of tree){const s=wireStyle(w.l,st(w.b)==="down",w.a),e=sv("path",{d:squarePath(w.pts),fill:"none",stroke:s.c,"stroke-width":s.w,"stroke-dasharray":w.l.approx||w.l.guess?"3 4":null,"data-cable":w.key,"data-from":w.a,"data-to":w.b});
  e.append(sv("title",{},title(N.get(w.a))+(A?" ("+A+")":"")+" ↔ "+title(N.get(w.b))+(B?" ("+B+")":"")));C.append(e);w.s2=s}
 for(const{w,A,B,R}of tree){if(w.tag||w.said)continue;write(R,B&&cut(B,14),{fill:"var(--soft)",...hot(w.b,parent.get(w.b).cp)},.6);write(w.pts,A&&cut(A,14),{fill:"var(--soft)",...hot(w.a,parent.get(w.b).pp)},.6)}
 for(const{w,R}of tree){if(blockedLink(w.l))write(R,"bloccato da STP",{fill:"var(--warn)"});const t=w.s2.t;if(t&&Math.max(t.t[0],t.t[1])>=1000)write(R,"↓"+rate(t.t[0])+" ↑"+rate(t.t[1]),{fill:"var(--ink)"})}
 for(const l of extra){const a=pos.get(l.a),b=pos.get(l.b);if(!a||!b)continue;const s=wireStyle(l),w=ways.find(r=>r.side&&r.l===l),way=w.pts;
  Y.append(sv("path",{d:squarePath(way),fill:"none",stroke:l.gw?s.c:l.second?"var(--accent)":"var(--warn)","stroke-width":s.w,"stroke-dasharray":l.guess?"3 4":l.gw?null:"7 4","data-extra":1,"data-cable":w.key}));
  if(l.gw&&!l.guess)Y.lastChild.append(sv("title",{},title(N.get(l.a))+" "+pname(N.get(l.a),l.ap)+" ↔ "+title(N.get(l.b))));
  if(l.guess)Y.lastChild.append(sv("title",{},title(N.get(l.a))+" "+pname(N.get(l.a),l.ap)+" ↔ "+title(N.get(l.b))+": probabile, porta accesa, stesse VLAN, nessun MAC"+(l.same?", stesso numero di porta come le altre coppie":"")));
  if(!l.gw)for(const{x,y}of[w.s,w.t])T.append(sv("circle",{cx:x,cy:y,r:3.5,fill:l.second?"var(--accent)":"var(--warn)"}))}
 let x0=1e9,y0=1e9,x1=-1e9,y1=-1e9;for(const p of pos.values()){x0=Math.min(x0,p.x);x1=Math.max(x1,p.x+p.w+(p.b?40:0));y0=Math.min(y0,p.cy-p.h/2-(p.up||0));y1=Math.max(y1,p.cy+p.h/2+(p.dn||0)+(p.b?30:0))}
 for(const w of ways)for(const[x,y]of w.pts){x0=Math.min(x0,x);x1=Math.max(x1,x);y0=Math.min(y0,y);y1=Math.max(y1,y)}
 const m=$('#view [data-stp]')?24:0;bounds=pos.size?{x:x0-m,y:y0-m,w:x1-x0+2*m,h:y1-y0+2*m}:null;move();
 if(focus)$$("#view [data-id]").find(e=>e.dataset.id===focus)?.focus({preventScroll:true});
 if(!dragging)drawDevs();else placeDevs();
}
function nodeG(id,p,hit,inside=0){
 const n=N.get(id),g=sv("g",{transform:`translate(${p.x} ${p.cy-p.h/2})`,"data-id":id,tabindex:0,role:"button","aria-label":title(n)+", "+KIND[n.type],style:"cursor:pointer"});
 const on=id===sel,big=isBox(n);
 /* alone della ricerca: spessore fisso sullo schermo, cosi' si vede anche con la mappa rimpicciolita */
 if(hit||inside)for(const[w,c]of big?[[11,"#1c1600"],[8,"var(--hit)"]]:[[5,"#1c1600"],[2.5,"var(--hit)"]])g.append(sv("rect",{x:big?-3:-5,y:big?-3:1,width:p.w+(big?6:12),height:big?p.h+6:22,rx:6,fill:"none",stroke:c,"stroke-width":w,"vector-effect":"non-scaling-stroke","data-halo":hit?"hit":"inside","pointer-events":"none"}));
 if(isBox(n)){
  g.append(sv("rect",{width:p.w,height:p.h,rx:4,fill:n.standby?"var(--spare)":isGate(n)?"var(--gate)":"var(--case)",stroke:on?"var(--accent)":hit?"var(--hit)":isGate(n)?"var(--gate)":"var(--case)","stroke-width":on||hit?3:n.standby?1.5:1,"stroke-dasharray":n.standby&&!on&&!hit?"5 3":null}));
  g.append(sv("circle",{cx:p.w-12,cy:14,r:4.5,fill:col(id)}));
  g.append(sv("text",{x:11,y:19,"font-size":13,"font-weight":600,fill:"var(--case-ink)"},cut(title(n),30)));
  const f=plate(n);g.append(sv("text",{x:11,y:35,"font-size":12,fill:"var(--case-ink)",opacity:.75},f.sub));
  for(const q of f.panels){const ox=q.x+f.lw,oy=q.y+(f.kind?4:0);
   if(f.kind){g.append(sv("rect",{x:q.x,y:q.y,width:f.pw,height:f.ph,rx:2,fill:"var(--slot)"}),sv("text",{x:q.x+f.lw/2,y:q.y+f.ph/2+4,"font-size":12,"font-weight":600,"text-anchor":"middle",fill:"var(--case-ink)"},q.g||"…"))}
   for(const l of q.leds){const o=operOf(id,l.p),off=l.p.admin===2;const e=sv("rect",{x:ox+l.x,y:oy+l.y,width:7,height:7,rx:1,"data-port":id+"|"+l.p.i,fill:off?"none":blockedPort(id,l.p.i)?"var(--block)":o===1?"var(--up)":"var(--led-off)",stroke:off?"var(--led-off)":"none"});
    e.append(sv("title",{},l.p.name+(l.p.alias?" ("+l.p.alias+")":"")+": "+(off?"disabilitata":blockedPort(id,l.p.i)?"bloccata da Spanning Tree":o===1?"collegata":"libera")));g.append(e)}}
 }else{
  g.append(sv("rect",{x:-2,y:1,width:p.w+6,height:22,rx:4,fill:hit?"var(--hit)":on?"var(--surface)":"var(--bg)",stroke:on?"var(--accent)":"none","stroke-width":2}));
  g.setAttribute("transform",`translate(${p.x} ${p.cy-12})`);g.append(sv("path",{d:ICON[n.type]||ICON.host,transform:"translate(3 4)",fill:"none",stroke:col(id),"stroke-width":1.7,"stroke-linecap":"round","stroke-linejoin":"round"}));
  const t=sv("text",{x:25,y:16.5,"font-size":13,fill:hit?"#1c1600":st(id)==="down"?"var(--down)":"var(--ink)","font-weight":n.type==="host"&&!hit?400:600},cut(title(n),34));
  if(n.ip&&n.ip!==title(n))t.append(sv("tspan",{dx:8,fill:hit?"#1c1600":"var(--soft)","font-weight":400},n.ip));
  if(guessText(n))t.append(sv("tspan",{dx:8,fill:hit?"#1c1600":"var(--accent)","font-weight":400},guessText(n)));g.append(t)}
 if(p.tags?.length){g.append(sv("rect",{y:p.h+2,width:p.w,height:tagH(p)-2,rx:4,fill:"var(--surface)",stroke:p.tags.every(t=>t.l.second)?"var(--accent)":"var(--warn)","stroke-width":1}));
  p.tags.forEach((t,i)=>{const e=sv("text",{x:11,y:p.h+17+i*17,"font-size":12,fill:"var(--ink)","data-tag":1});e.append(sv("tspan",{"font-weight":700},t.port),sv("tspan",{},t.to));if(t.st)e.append(sv("tspan",{fill:t.st.startsWith("attiva")?"var(--down)":t.st.startsWith("secondo")?"var(--accent)":"var(--warn)","font-weight":600}," · "+t.st));g.append(e)})}
 if(p.b){const e=sv("g",{"data-balloon":1}),t0=-p.b.h;e.append(sv("path",{d:`M4 ${t0}H${p.b.w-4}a4 4 0 0 1 4 4V-12a4 4 0 0 1 -4 4H26L20 -2L14 -8H4a4 4 0 0 1 -4 -4V${t0+4}a4 4 0 0 1 4 -4Z`,fill:"var(--block)"}),
   sv("text",{x:9,y:t0+14,"font-size":12,"font-weight":700,fill:"#231a08"},p.b.head));
  p.b.rows.forEach((q,i)=>{const t=sv("text",{x:11,y:t0+14+(i+1)*16,"font-size":12,fill:"#231a08"});t.append(sv("tspan",{"font-weight":700},q.port),sv("tspan",{},q.to));e.append(t)});g.append(e)}
 const c=(kids.get(id)||[]).length,sh=layout.vis(id).length,mute=silent(id).length,more=sh<c||mute&&!(kids.get(id)||[]).some(layout.host);
 if(more||(kids.get(id)||[]).some(layout.host)){const b=sv("g",{"data-fold":id,transform:`translate(${p.w+(isBox(n)?0:8)} ${isBox(n)?p.h/2:12})`});
  const here=devs===id,label=more&&!here?inside?inside+(inside===1?" trovato":" trovati"):"+"+(c-sh+mute):"−",w=Math.max(16,label.length*7+8);b.append(sv("rect",{x:-w/2,y:-8,width:w,height:16,rx:8,fill:inside?"var(--hit)":"var(--surface)",stroke:inside?"#1c1600":"var(--wire)"}),sv("text",{y:4,"font-size":11,"text-anchor":"middle",...(inside?{"font-weight":700}:{}),fill:inside?"#1c1600":"var(--ink)"},label));
  b.append(sv("title",{},more&&!here?(sh<c?"Mostra i dispositivi di ":"Mostra le porte accese senza dispositivi noti di ")+title(n):"Nascondi i dispositivi di "+title(n)));g.append(b)}
 return g}
function move(){$("#view").setAttribute("transform",`translate(${view.x} ${view.y}) scale(${view.k})`);placeDevs()}
function fit(){if(!bounds)return;const r=$("#map").getBoundingClientRect();if(!r.width)return;const k=Math.min(1.15,(r.width-70)/bounds.w,(r.height-90)/bounds.h);view.k=Math.max(k,.12);view.x=(r.width-bounds.w*view.k)/2-bounds.x*view.k;view.y=Math.max(20,(r.height-60-bounds.h*view.k)/2)-bounds.y*view.k;move()}
function zoom(f,cx,cy){const r=$("#map").getBoundingClientRect();cx??=r.width/2;cy??=r.height/2;const k=Math.min(3,Math.max(.1,view.k*f));view.x=cx-(cx-view.x)*k/view.k;view.y=cy-(cy-view.y)*k/view.k;view.k=k;move()}
function reveal(id){let top=parent.get(id),hid=null,j=id;for(;top;top=parent.get(j)){if(layout.host(j)&&!layout.open(top.id))hid=top.id;j=top.id}
 if(hid&&pos.has(hid)){draw();center(hid);openDevs(hid,id);return}   /* nascosto: si apre l'elenco del suo switch, la mappa resta com'e' */
 closeDevs();let p=parent.get(id),ch=false;let k=id;while(p){if(layout.host(k)&&!layout.open(p.id)){turn(p.id);ch=true}k=p.id;p=parent.get(k)}if(ch||!pos.has(id))layout();draw();center(id)}
function center(id){const q=pos.get(id);if(!q)return;const r=$("#map").getBoundingClientRect();view.k=Math.max(view.k,.8);view.x=r.width/2-(q.x+q.w/2)*view.k;view.y=r.height/2-q.cy*view.k;move()}
function setHosts(v){closeDevs();showHosts=v;flip.clear();store.set("hosts",v?"1":"0")}
function turn(id){flip.delete(id)||flip.add(id)}
function pick(id,go){if(big&&big.id!==id)hideBig();sel=id;tab("det");if(go)reveal(id);else draw();details()}

/* ---------- puntatore: sposta la vista, trascina uno switch con i suoi dispositivi, pizzica per zoomare ---------- */
const map=$("#map"),ptr=new Map();let grab=null,later=null;
function carry(id,dx,dy){for(const k of crew(id)){const p=pos.get(k);if(p){p.x+=dx;p.cy+=dy}}}
/* lasciato sopra qualcos'altro: il posto libero piu' vicino. Restituisce di quanto si e' spostato ancora */
function settle(id){if(!isBox(N.get(id)))return[0,0];const c=crew(id),A=[],B=[];for(const r of obstacles())if(!r[5])(c.has(r[4])?A:B).push(r);const m=12,bad=(x,y)=>A.some(a=>B.some(b=>a[0]+x-m<b[2]&&b[0]<a[2]+x+m&&a[1]+y-m<b[3]&&b[1]<a[3]+y+m));
 for(let r=0;r<=1600;r+=16){let best=null;for(let k=-r;k<=r;k+=16)for(const[x,y]of[[k,-r],[k,r],[-r,k],[r,k]])if((!best||Math.hypot(x,y)<Math.hypot(...best))&&!bad(x,y))best=[x,y];if(best){carry(id,...best);return best}}return[0,0]}
map.addEventListener("pointerdown",e=>{if(e.button)return;map.setPointerCapture(e.pointerId);ptr.set(e.pointerId,[e.clientX,e.clientY]);const f=e.target.closest("[data-fold]"),n=e.target.closest("[data-id]");
 grab={x:e.clientX,y:e.clientY,vx:view.x,vy:view.y,id:n?.dataset.id,fold:f?.dataset.fold,port:e.target.closest("[data-port]")?.dataset.port,moved:false,dx:0,dy:0};if(ptr.size>1)grab=null});
map.addEventListener("pointermove",e=>{if(!ptr.has(e.pointerId))return;const old=ptr.get(e.pointerId);
 if(ptr.size===2){const o=[...ptr].find(([k])=>k!==e.pointerId)[1],d0=Math.hypot(old[0]-o[0],old[1]-o[1]),d1=Math.hypot(e.clientX-o[0],e.clientY-o[1]),r=map.getBoundingClientRect();if(d0)zoom(d1/d0,(e.clientX+o[0])/2-r.left,(e.clientY+o[1])/2-r.top)}
 ptr.set(e.pointerId,[e.clientX,e.clientY]);if(!grab)return;const dx=e.clientX-grab.x,dy=e.clientY-grab.y;if(!grab.moved&&Math.hypot(dx,dy)<5)return;grab.moved=true;closePop();
 if(grab.id&&grab.id!=="?"){dragging=grab.id;const nx=dx/view.k,ny=dy/view.k;carry(grab.id,nx-grab.dx,ny-grab.dy);grab.dx=nx;grab.dy=ny;later??=requestAnimationFrame(()=>{later=null;if(dragging)draw()})}else{map.classList.add("pan");view.x=grab.vx+dx;view.y=grab.vy+dy;move()}});
function drop(e){ptr.delete(e.pointerId);map.classList.remove("pan");const g=grab;grab=null;dragging=false;if(later){cancelAnimationFrame(later);later=null}if(!g)return;if(e.type==="pointercancel"){if(g.moved){layout();draw()}return}
 if(g.moved){if(g.id&&g.id!=="?"){const o=shiftOf(g.id),q=settle(g.id),v=[o[0]+g.dx+q[0],o[1]+g.dy+q[1],o[2],o[3]].map(Math.round);S.offsets[g.id]=v;const h=held?.at[g.id];if(h){h[0]+=g.dx+q[0];h[1]+=g.dy+q[1]}layout();draw();run(api("offsets",{id:g.id,dx:v[0],dy:v[1]}).then(keep))}return}
 if(g.port)return openPop(g.port,e.clientX,e.clientY);closePop();
 if(g.fold)fold(g.fold);else if(g.id){if(g.id!==devs)closeDevs();press(g.id)}else{closeDevs();sel=null;draw();details()}}
map.addEventListener("pointerup",drop);map.addEventListener("pointercancel",drop);
map.addEventListener("wheel",e=>{e.preventDefault();closePop();const r=map.getBoundingClientRect();zoom(Math.exp(-e.deltaY*(e.deltaMode?.03:.0015)),e.clientX-r.left,e.clientY-r.top)},{passive:false});
map.addEventListener("keydown",e=>{const id=e.target.closest("[data-id]")?.dataset.id;if(id&&(e.key==="Enter"||e.key===" ")){e.preventDefault();press(id)}});
/* + : l'elenco si apre in un riquadro sopra la mappa, che non si sposta. Con Host acceso i dispositivi sono gia' sulla mappa e il - li nasconde */
let devs=null,devsFind="";
function closeDevs(){if(!devs)return;devs=null;devsFind="";$("#devs").hidden=true;$("#devs").replaceChildren();if(!dragging)draw()}
function openDevs(id,show){closePop();devsFind="";devs=id;$("#devs").replaceChildren();draw();if(show)$("#devs [aria-current=true]")?.scrollIntoView({block:"center"})}
function placeDevs(){const p=devs&&pos.get(devs),d=$("#devs");if(!p||d.hidden)return;const s=$("#stage").getBoundingClientRect(),w=d.offsetWidth,h=d.offsetHeight,r=view.x+(p.x+p.w)*view.k+18,l=view.x+p.x*view.k-w-12,y=view.y+p.cy*view.k-h/2;
 d.style.left=Math.max(8,Math.min(r+w>s.width-8&&l>=8?l:r,s.width-w-8))+"px";d.style.top=Math.max(8,Math.min(y,s.height-h-8))+"px"}
/* cavi verso cio' che resta sulla mappa: switch, gateway, switch non gestiti in mezzo; anche quelli bloccati da STP, visti dai due capi */
function cables(id){const n=N.get(id),out=neighbours(id).filter(z=>N.has(z.o)&&pos.has(z.o)&&!((kids.get(id)||[]).includes(z.o)&&layout.host(z.o))).map(z=>({id:z.o,i:z.mine,his:z.his,guess:z.l.guess})),has=(o,i)=>out.some(q=>q.id===o&&q.i===i);
 for(const p of n.ports)if(blockedPort(id,p.i)&&p.peer&&N.has(p.peer.id)&&!has(p.peer.id,p.i)&&!echo(n,p))out.push({id:p.peer.id,i:p.i,his:p.peer.port,stp:true});
 for(const o of S.nodes)if(o.id!==id)for(const p of o.ports)if(p.peer?.id===id&&p.peer.port!=null&&blockedPort(o.id,p.i)&&!has(o.id,p.peer.port))out.push({id:o.id,i:p.peer.port,his:p.i,stp:true});
 return out}
function drawDevs(){const d=$("#devs");if(!devs)return;const n=N.get(devs);const mute=n?silent(devs):[],hs=(kids.get(devs)||[]).filter(layout.host);if(!n||!pos.has(devs)||(hs.length?hs.every(k=>pos.has(k)):!mute.length)){devs=null;d.hidden=true;d.replaceChildren();return}
 const rows=[],q=devsFind.trim().toLowerCase(),is=m=>!q||[title(m),m.name,m.vendor,m.note,...m.ips,...m.macs].some(v=>v&&v.toLowerCase().includes(q));let tot=0;
 const add=(k,port,lev)=>{const m=N.get(k),sub=kids.get(k)||[];if(m.type!=="hub")tot++;const at=rows.length;sub.forEach(j=>add(j,"",lev+1));if(is(m)||rows.length>at)rows.splice(at,0,{m,port,lev})};
 /* dispositivi, porte mute e cavi verso altri switch insieme, nell'ordine del frontale */
 const wires=cables(devs);
 const all=[...(kids.get(devs)||[]).filter(k=>!pos.has(k)).map(k=>({k,r:portRank(n,parent.get(k).pp)})),...mute.map(p=>({p,r:portRank(n,p.i)})),...wires.map(w=>({w,r:portRank(n,w.i)}))].sort((a,b)=>a.r-b.r);
 for(const{k,p,w}of all)if(k)add(k,pname(n,parent.get(k).pp)||"",0);else if(w){if(!q||is(N.get(w.id))||pname(n,w.i).toLowerCase().includes(q))rows.push({w})}else if(!q||[p.name,short(p.name),p.alias,"nessun dispositivo noto"].some(v=>v&&v.toLowerCase().includes(q)))rows.push({p});
 let list=$("#devs .dl"),head=$("#devs .dh");const y=list?.scrollTop||0;
 if(!list){list=el("div",{className:"dl"});head=el("div",{className:"dh"});const f=el("input",{className:"df",type:"search",placeholder:"Cerca nell'elenco","aria-label":"Cerca nell'elenco",on:{input:e=>{devsFind=e.target.value;drawDevs()}}});d.replaceChildren(head,f,list);f.hidden=tot+mute.length+wires.length<9}
 head.replaceChildren(el("div",{},el("b",{textContent:title(n)}),el("div",{className:"sub",textContent:[n.ip!==title(n)?n.ip:"",tot+(tot===1?" dispositivo":" dispositivi"),mute.length?mute.length+(mute.length===1?" porta accesa senza dispositivi noti":" porte accese senza dispositivi noti"):"",wires.length?wires.length+(wires.length===1?" cavo":" cavi")+" verso altri apparati":""].filter(Boolean).join(" · ")})),el("button",{type:"button","aria-label":"Chiudi",textContent:"×",on:{click:closeDevs}}));
 list.replaceChildren(...rows.map(({m,port,lev,p,w})=>{
  if(w){const o=N.get(w.id),i=sv("svg",{width:18,height:16,viewBox:"0 0 18 16"}),his=pname(o,w.his);i.append(sv("path",{d:ICON[o.type]||ICON.switch,fill:"none",stroke:w.stp?"var(--block)":"var(--accent)","stroke-width":1.7,"stroke-linecap":"round","stroke-linejoin":"round"}));
   const b=el("button",{type:"button",className:"dv wire",title:"Cavo verso "+title(o)+(his?", porta "+his:"")+(w.stp?", bloccato da Spanning Tree":w.guess?", probabile":""),on:{click:()=>pick(o.id)}},el("span",{className:"dp",textContent:pname(n,w.i)+(w.guess?"?":"")}),i,el("span",{className:"dn",textContent:title(o)}),el("span",{className:"ds",textContent:[his&&!isGate(o)?"porta "+his:"",w.stp?"bloccato da STP":""].filter(Boolean).join(" · ")}));
   if(o.id===sel)b.setAttribute("aria-current","true");b.dataset.wire=o.id;return b}
  if(p){const i=sv("svg",{width:18,height:16,viewBox:"0 0 18 16"});i.append(sv("rect",{x:4.5,y:4.5,width:7,height:7,rx:1,fill:"var(--up)"}));
   const b=el("button",{type:"button",className:"dv mute",title:"Porta "+p.name+": accesa, ma lo switch non ci vede nessun MAC. Chi è collegato non trasmette: apparato spento, in sospensione o fermo.",on:{click:e=>openPop(n.id+"|"+p.i,e.clientX,e.clientY)}},el("span",{className:"dp",textContent:short(p.name)}),i,el("span",{className:"dn",textContent:"Nessun dispositivo noto"}),el("span",{className:"ds",textContent:p.alias||"accesa"}));b.dataset.mute=p.i;return b}
  const i=sv("svg",{width:18,height:16,viewBox:"0 0 18 16"}),side=[m.ip&&m.ip!==title(m)?m.ip:"",m.type==="hub"?guessText(m):!m.name&&!m.label?m.vendor:""].filter(Boolean).join(" · ");i.append(sv("path",{d:ICON[m.type]||ICON.host,fill:"none",stroke:col(m.id),"stroke-width":1.7,"stroke-linecap":"round","stroke-linejoin":"round"}));
  const b=el("button",{type:"button",className:"dv",title:[title(m),m.ip,m.macs[0],m.vendor].filter((v,j,a)=>v&&a.indexOf(v)===j).join("\n"),on:{click:()=>pick(m.id)}},el("span",{className:"dp",textContent:port}),i,el("span",{className:"dn",textContent:title(m)}),el("span",{className:"ds",textContent:side}));
  if(lev)i.style.marginLeft=lev*18+"px";if(m.id===sel)b.setAttribute("aria-current","true");if(hits.includes(m.id))b.classList.add("hit");b.dataset.dev=m.id;return b}));
 if(!rows.length)list.append(el("p",{className:"sub",style:"margin:8px 12px",textContent:"Nessun dispositivo trovato."}));
 d.hidden=false;list.scrollTop=y;placeDevs()}
function fold(id){if(devs===id)return closeDevs();if(!(kids.get(id)||[]).some(layout.host)||!layout.open(id)&&(isBox(N.get(id))||!showHosts))return openDevs(id);closeDevs();const a=pos.get(id),x=a.x,y=a.cy;turn(id);layout();const b=pos.get(id);view.x+=(x-b.x)*view.k;view.y+=(y-b.cy)*view.k;draw();keep()} /* lo switch cliccato resta fermo sullo schermo */

/* ---------- VLAN di una porta ---------- */
function vlanBox(n,p){const box=el("div",{className:"vlans"}),group=p.lag&&!p.tag&&!p.untag?n.ports.find(q=>q.i===p.lag):null,q=group||p;
 const names=t=>{const out=[];for(const x of t.split(", ").filter(Boolean)){const[a,b]=x.split("-").map(Number);if(b&&b-a>40){out.push([x,""]);continue}for(let v=a;v<=(b||a);v++)out.push([v,n.vlans?.[v]||""])}return out};
 const row=(k,t,none)=>box.append(el("div",{className:"vk",textContent:k}),el("div",{className:"vv"},...(t?names(t).map(([v,m])=>el("span",{className:"chip"},el("b",{textContent:v}),m&&m.toLowerCase()!=="vlan"+v?" "+m:"")):[el("span",{className:"sub",textContent:none})])));
 if(group)box.append(el("div",{className:"sub wide",textContent:"Fa parte di "+short(group.name)+": le VLAN sono quelle dell'aggregazione."}));
 if(n.vlancfg){row("Untagged",q.untag,"nessuna");row("Tagged",q.tag,"nessuna");
  if(p.pvid&&q.untag&&!names(q.untag).some(([v])=>v===p.pvid))box.append(el("div",{className:"bad wide",textContent:"PVID "+p.pvid+": diverso dalla VLAN untagged, da controllare."}))}
 else{if(p.pvid)row("PVID",String(p.pvid),"");row("Viste passare",q.heard,"nessuna");
  box.append(el("div",{className:"sub wide",textContent:"Lo switch non pubblica la configurazione via SNMP: non so quali siano tagged. L'elenco viene dalla tabella MAC e può essere incompleto."}))}
 return box}
let popKey=null;
function closePop(){$("#pop").hidden=true;popKey=null}
function openPop(key,x,y){const cut2=key.lastIndexOf("|"),n=N.get(key.slice(0,cut2)),p=portOf(n,+key.slice(cut2+1));if(!p)return;if(popKey===key)return closePop();popKey=key;
 const o=operOf(n.id,p),nb=neighbours(n.id).filter(z=>z.mine===p.i&&N.has(z.o)),pop=$("#pop"),sp=p.speed>=1e9?p.speed/1e9+" Gb/s":p.speed?p.speed/1e6+" Mb/s":"";
 pop.replaceChildren(el("button",{className:"px","aria-label":"Chiudi",textContent:"×",on:{click:closePop}}),el("b",{textContent:short(p.name)}),el("div",{className:"sub",textContent:title(n)+(p.alias?" · "+p.alias:"")}),
  el("div",{className:"pst"},dot(blockedPort(n.id,p.i)?"block":o===1?"up":""),(p.admin===2?"Disabilitata":blockedPort(n.id,p.i)?"Bloccata da Spanning Tree":o===1?"Collegata":"Libera")+(o===1&&sp?" · "+sp:"")),
  nb.length?el("div",{className:"sub",textContent:"Verso "+nb.slice(0,2).map(z=>title(N.get(z.o))+(z.his!=null?" ("+pname(N.get(z.o),z.his)+")":"")).join(", ")+(nb.length>2?" e altri "+(nb.length-2):"")}):p.peer&&blockedPort(n.id,p.i)?el("div",{className:"sub",textContent:"Verso "+farOf(n,p)}):"",vlanBox(n,p));
 pop.hidden=false;const s=$("#stage").getBoundingClientRect(),w=pop.offsetWidth,h=pop.offsetHeight;pop.style.left=Math.max(8,Math.min(x-s.left+10,s.width-w-8))+"px";pop.style.top=Math.max(8,y-s.top+14+h>s.height-8?y-s.top-h-12:y-s.top+14)+"px"}
document.addEventListener("keydown",e=>{if(e.key!=="Escape"||document.querySelector("dialog[open]"))return;if(!$("#pop").hidden)closePop();else if(devs)closeDevs();else closeBig()});

/* ---------- switch ingrandito al centro, con i nomi dentro le porte ---------- */
let big=null;                              /* {id, prev: cosa era selezionato prima} */
function press(id){const n=N.get(id);if(!n||!isSw(n))return pick(id);const again=sel===id;pick(id);if(again)openBig(id,id)} /* primo clic: dettagli; secondo: si ingrandisce */
function hideBig(){big=null;closePop();$("#big").hidden=true;$("#big").replaceChildren()}
/* il nome su piu' righe: "Gi1/0/" e "24"; "sfp-", "sfp", "plus" e "1" */
function portLines(name){const s=short(name).trim(),m=/^(.*?)(\d+)$/.exec(s);if(!m||!m[1])return[s];return[...m[1].split(/(?<=[-\s])|(?=plus)/i).map(t=>t.trim()).filter(Boolean),m[2]]}
function bigSvg(n,W,H){const x=parts(n),top=62,foot=30,gap=10,side=x.kind?Math.max(...x.groups.map(g=>tw(g.g||"…",1)))*1.3+22:0,G=x.groups.map(g=>({g:g.g,ports:g.ports,u:Math.max(g.w-7,0)/9+1,r:g.two?2:1})),u=Math.max(1,...G.map(g=>g.u));let c=0,ch=0,cols=1;
 /* la misura delle porte piu' grande che entra nella finestra, con i pannelli su una o due colonne */
 for(const k of G.length>1?[1,2]:[1]){let rows=0;for(let i=0;i<G.length;i+=k)rows+=Math.max(...G.slice(i,i+k).map(g=>g.r));const lines=Math.ceil(G.length/k),z=Math.min(64,((W-24-(k-1)*gap)/k-side-16)/u,(H-top-foot-lines*(gap+12))/rows);if(z>c){c=z;cols=k;ch=Math.min(z*1.4,(H-top-foot-lines*(gap+12))/rows)}}
 c=Math.max(24,c);ch=Math.max(c,ch);if(!G.some(g=>g.ports.some(q=>portLines(q.p.name).length>2)))ch=c;const pw=side+u*c+16,w=Math.max(24+cols*pw+(cols-1)*gap,tw(title(n),1)*1.5+60,400);let y=top;
 const s=sv("svg",{"data-big":n.id});
 for(let i=0;i<G.length;i+=cols){const row=G.slice(i,i+cols),h=Math.max(...row.map(g=>g.r))*ch+12;row.forEach((g,j)=>{const ox=12+j*(pw+gap);
   if(x.kind)s.append(sv("rect",{x:ox,y,width:pw,height:h,rx:4,fill:"var(--slot)"}),sv("text",{x:ox+side/2+2,y:y+h/2+6,"font-size":17,"font-weight":600,"text-anchor":"middle",fill:"var(--case-ink)"},g.g||"…"));
   for(const q of g.ports){const p=q.p,o=operOf(n.id,p),off=p.admin===2,blk=!off&&blockedPort(n.id,p.i),a=c-4,ah=ch-4,e=sv("g",{"data-port":n.id+"|"+p.i,transform:`translate(${ox+side+8+q.x/9*c+2} ${y+6+q.y/10*ch+2})`});
    e.append(sv("rect",{width:a,height:ah,rx:3,fill:off?"none":blk?"var(--block)":o===1?"var(--up)":"var(--led-off)",stroke:off?"var(--led-off)":"none","pointer-events":"all"}));
    const L=portLines(p.name),last=L.length-1,sizes=L.map((t,k)=>Math.min(k===last?a*.42:a*(last>1?.36:.27),(a-4)/Math.max(tw(t,1),1)*13)),fit=Math.min(1,(ah-2)/sizes.reduce((v,z)=>v+z*1.08,0));sizes.forEach((z,k)=>sizes[k]=z*fit);let ty=(ah-sizes.reduce((v,z)=>v+z*1.08,0))/2;
    L.forEach((t,k)=>{ty+=sizes[k]*1.08;e.append(sv("text",{x:a/2,y:ty-sizes[k]*.2,"font-size":sizes[k],"font-weight":600,"text-anchor":"middle",fill:off?"var(--case-ink)":blk?"#231a08":o===1?"var(--on-port)":"#fff"},t))});
    e.append(sv("title",{},p.name+(p.alias?" ("+p.alias+")":"")+": "+(off?"disabilitata":blk?"bloccata da Spanning Tree":o===1?"collegata":"libera")));s.append(e)}});y+=h+gap}
 const h=y+foot-gap+4;s.prepend(sv("rect",{x:1,y:1,width:w-2,height:h-2,rx:8,fill:"var(--case)",stroke:"var(--accent)","stroke-width":2}),sv("text",{x:16,y:28,"font-size":19,"font-weight":600,fill:"var(--case-ink)"},title(n)),sv("text",{x:16,y:49,"font-size":14,fill:"var(--case-ink)",opacity:.8},plate(n).sub),sv("circle",{cx:w-20,cy:22,r:6,fill:col(n.id)}));
 s.append(sv("text",{x:16,y:h-11,"font-size":12,fill:"var(--case-ink)",opacity:.75},"Clic su una porta: VLAN. Clic sullo switch: torna alla mappa."));
 for(const[k,v]of Object.entries({width:w,height:h,viewBox:`0 0 ${w} ${h}`}))s.setAttribute(k,v);return s}
function drawBig(){if(!big||big.closing)return;const n=N.get(big.id),b=$("#big");if(!n||!isSw(n))return hideBig();if(b.firstChild?.getAnimations().some(a=>a.playState==="running"))return;
 const top=b.scrollTop;b.replaceChildren(bigSvg(n,b.clientWidth-32,b.clientHeight-76));b.scrollTop=top}
/* cresce dal suo posto sulla mappa e ci ritorna */
function flight(id,back){const s=$("#big svg"),m=$$("#view [data-id]").find(e=>e.dataset.id===id)?.querySelector("rect");if(!s||!m||matchMedia("(prefers-reduced-motion:reduce)").matches)return null;
 const a=m.getBoundingClientRect(),b=s.getBoundingClientRect(),f=[{transform:`translate(${a.x+a.width/2-b.x-b.width/2}px,${a.y+a.height/2-b.y-b.height/2}px) scale(${a.width/b.width},${a.height/b.height})`,opacity:.3},{transform:"none",opacity:1}];
 return s.animate(back?f.reverse():f,{duration:260,easing:"ease-in-out",fill:back?"forwards":"none"})}
function openBig(id,prev){closeDevs();big={id,prev};$("#big").hidden=false;drawBig();flight(id,false)}
function closeBig(){if(!big||big.closing)return;const b=big;b.closing=true;closePop();const end=()=>{if(big!==b)return;hideBig();sel=N.has(b.prev)?b.prev:null;draw();details()},f=flight(b.id,true);if(f)f.onfinish=end;else end()}
$("#big").addEventListener("click",e=>{const p=e.target.closest("[data-port]");if(p)openPop(p.dataset.port,e.clientX,e.clientY);else closeBig()});

/* ---------- pannello ---------- */
function tab(t){$$("nav button").forEach(b=>b.setAttribute("aria-selected",b.dataset.t===t));["det","list","ev"].forEach(x=>$("#"+x).hidden=x!==t);({list:devices,ev:events}[t]||(()=>{}))()}
$$("nav button").forEach(b=>b.onclick=()=>tab(b.dataset.t));
const goTo=n=>el("button",{className:"linkish",textContent:title(n),on:{click:()=>pick(n.id,true)}});
const dot=c=>el("span",{className:"dot "+c});
/* porte fisiche accese dove lo switch non vede nessun MAC e senza un cavo gia' disegnato: il cavo c'e', chi c'e' in fondo tace */
function silent(id){
 if(silent.rev!==S.rev||silent.nodes!==S.nodes){silent.rev=S.rev;silent.nodes=S.nodes;silent.memo=new Map();const used=silent.used=new Set();
  for(const l of S.links)used.add(l.a+"|"+l.ap).add(l.b+"|"+l.bp);
  for(const n of S.nodes)for(const p of n.ports)if(p.peer?.id&&blockedPort(n.id,p.i))used.add(p.peer.id+"|"+p.peer.port)}   /* l'altro capo di un cavo bloccato e' gia' disegnato in giallo */
 let out=silent.memo.get(id);if(out)return out;const n=N.get(id);
 out=n&&isSw(n)?n.ports.filter(p=>p.quiet&&!p.logical&&!p.lag&&[6,117,62,69].includes(p.type)&&p.admin!==2&&operOf(id,p)===1&&!blockedPort(id,p.i)&&!silent.used.has(id+"|"+p.i)):[];
 silent.memo.set(id,out);return out}
function neighbours(id){return S.links.flatMap(l=>l.a===id?[{o:l.b,mine:l.ap,his:l.bp,l}]:l.b===id?[{o:l.a,mine:l.bp,his:l.ap,l}]:[])}
let openPort=null;
function guesses(d,n){const hub=n.type==="hub",g=n.guess||[];if(!hub&&!g.length)return;
 d.append(el("h3",{textContent:hub?"Quale può essere il suo IP":"Potrebbe essere uno switch con SNMP spento"}));
 if(hub&&n.hint)d.append(el("p",{className:"sub",textContent:n.hint}));
 if(!g.length){d.append(el("p",{className:"sub",textContent:"Nessun candidato fra i dispositivi collegati. Può essere uno switch senza gestione, oppure con l'IP in una rete non analizzata."}));return}
 g.forEach(x=>{const c=N.get(x.id),b=el("div",{className:"guess"});
  b.append(el("div",{},hub&&c?el("button",{className:"linkish",textContent:x.ip||x.mac,on:{click:()=>pick(x.id,true)}}):el("b",{textContent:x.ip||x.mac}),` · ${x.level}`),el("ul",{},...x.why.map(w=>el("li",{textContent:w}))));
  if(hub&&x.ip)b.append(el("div",{className:"acts"},el("a",{href:"http://"+x.ip,target:"_blank",rel:"noopener noreferrer",textContent:"Apri pagina web"}),el("button",{textContent:"Diagnosi SNMP",on:{click:()=>diag(x.ip)}})));
  d.append(b)});
 d.append(el("p",{className:"hint",textContent:"È un'ipotesi: conferma aprendo la pagina web. Se è uno switch, attiva SNMP e aggiorna la mappa."}))}
function details(){
 const d=$("#det");if(d.contains(document.activeElement)&&/INPUT|TEXTAREA/.test(document.activeElement.tagName)&&d.dataset.id===sel)return;
 const top=d.dataset.id===sel?d.scrollTop:0;if(d.dataset.id!==(sel||""))openPort=null;d.dataset.id=sel||"";d.replaceChildren();const n=N.get(sel);
 if(!n){d.append(el("p",{className:"sub",textContent:S.nodes.length?"Seleziona un dispositivo sulla mappa per vedere porte, traffico e collegamenti.":"Dopo aver creato la mappa qui compaiono i dettagli del dispositivo selezionato."}));return}
 const s=S.status[n.id];d.append(el("h2",{textContent:title(n)}));
 if(n.type==="cloud"){d.append(el("p",{className:"sub",textContent:n.descr}));return}
 d.append(el("div",{className:"sub"},(n.standby?"Secondo gateway della coppia (HA), di riserva":isGate(n)?"Gateway della rete":KIND[n.type]+(n.gateway?" · gateway della rete":""))+(n.me?" · questo computer":"")));
 const dl=el("dl"),row=(k,...v)=>v[0]&&dl.append(el("dt",{textContent:k}),el("dd",{},...v));
 if(n.type!=="hub")row("Stato",dot(s?.s||""),(STATE[s?.s]||(n.ip?"In attesa di controllo":"Nessun indirizzo IP noto"))+(s?.rtt!=null?" · "+String(s.rtt).replace(".",",")+" ms":""));
 row("IP",n.ips.slice(0,6).join(", ")+(n.ips.length>6?" e altri "+(n.ips.length-6):""));row("MAC",n.macs[0]);if(isGate(n)&&n.macs.length>1)row("Altre interfacce",n.macs.slice(1).join(", "));row("Produttore",n.vendor);
 if(!isSw(n))neighbours(n.id).slice(0,isGate(n)?24:6).forEach(x=>row("Collegato a",goTo(N.get(x.o)),x.his!=null?" porta "+pname(N.get(x.o),x.his):"",x.l.guess?" (probabile: porta accesa, stesse VLAN, nessun MAC"+(x.l.same?", stesso numero di porta come le altre coppie":"")+")":x.l.approx?" (posizione probabile)":""));
 for(const m of n.maybe||[])row("Da verificare",(m.ports.length?"VLAN "+m.vlan+(m.miss===1?": manca una porta, candidate ":": mancano "+m.miss+" porte, candidate ")+m.ports.map(([s,i])=>title(N.get(s))+" "+pname(N.get(s),i)).join(", ")+(m.more?" e altre":""):"VLAN "+m.vlan+": nessuna porta accesa e senza MAC. Controlla che il cavo ci sia"));
 row("VLAN",n.vlan&&String(n.vlan));row("Descrizione",n.descr);row("Luogo",n.location);if(n.last)row("Visto",when(n.last));d.append(dl);
 const acts=el("div",{className:"acts"});
 if(n.ip)acts.append(el("a",{href:"http://"+n.ip,target:"_blank",rel:"noopener noreferrer",textContent:"Apri pagina web"}));
 if(["host","printer"].includes(n.type)&&n.macs[0])acts.append(el("button",{textContent:"Accendi (WoL)",on:{click:()=>run(api("wol",{id:n.id}).then(()=>notice("Pacchetto Wake-on-LAN inviato.")))}}));
 if(isSw(n)&&S.root!==n.id)acts.append(el("button",{textContent:"Usa come radice",on:{click:()=>run(api("root",{id:n.id}).then(fit))}}));
 if(st(n.id)!=="up"&&n.type!=="hub")acts.append(el("button",{textContent:"Rimuovi",on:{click:()=>{const i=sel;sel=null;run(api("delete",{id:i}))}}}));
 if(n.type==="hub"||n.ip)acts.append(el("button",{textContent:"Diagnosi SNMP",on:{click:()=>diag(n.ip)}}));
 d.append(acts);
 if(isSw(n))ports(d,n);
 guesses(d,n);
 const save=k=>e=>run(api("node",{id:n.id,[k]:e.target.type==="checkbox"?e.target.checked:e.target.value}));
 d.append(el("h3",{textContent:"Annotazioni"}),el("label",{htmlFor:"nL",textContent:"Nome sulla mappa"}),el("input",{id:"nL",value:n.label,placeholder:n.name||n.ip,on:{change:save("label")}}),el("label",{htmlFor:"nN",textContent:"Nota"}),el("textarea",{id:"nN",rows:2,value:n.note,on:{change:save("note")}}));
 if(n.type!=="hub")d.append(el("label",{className:"chk"},el("input",{type:"checkbox",checked:n.watch,on:{change:save("watch")}}),"Avvisa via email se cambia stato"));
 d.scrollTop=top}
function ports(d,n){
 const nb=neighbours(n.id),ph=physical(n),list=n.ports.filter(p=>ph.includes(p)||p.type===161||nb.some(x=>x.mine===p.i)),up=ph.filter(p=>operOf(n.id,p)===1).length;
 d.append(el("h3",{textContent:`Porte: ${up} collegate su ${ph.length}`}));
 const X=parts(n),of=new Map();X.groups.forEach(g=>g.ports.forEach(q=>of.set(q.p,g.g)));
 if(X.kind){const hw=n.hw||{},ul=el("tbody");X.groups.forEach(g=>{const e=X.kind==="stack"?(hw.units||[]).find(u=>String(u.pos)===g.g):(hw.modules||[]).find(m=>g.g&&new RegExp("(^|[^A-Za-z0-9])"+g.g.replace("/","\\/")+"$","i").test(m.name));
   ul.append(el("tr",{},el("td",{textContent:partName(X,g.g)}),el("td",{},e?e.model||e.descr:"",e?.serial?el("div",{className:"sub",textContent:"S/N "+e.serial}):""),el("td",{className:"num",textContent:g.ports.filter(q=>operOf(n.id,q.p)===1).length+" su "+g.ports.length})))});
  d.append(el("table",{},el("thead",{},el("tr",{},el("th",{textContent:X.kind==="stack"?"Unità dello stack":"Modulo"}),el("th",{textContent:"Modello"}),el("th",{className:"num",textContent:"Collegate"}))),ul),el("h3",{textContent:"Collegamenti"}))}
 list.sort((a,b)=>portRank(n,a.i)-portRank(n,b.i));
 let head=null;const tb=el("tbody");list.forEach(p=>{const t=S.traffic[n.id+"|"+p.i],o=operOf(n.id,p),who=nb.filter(x=>x.mine===p.i);
  if(o!==1&&!who.length&&!p.alias)return;
  const h=of.has(p)?of.get(p):"\u0000";if(X.kind&&h!==head){head=h;tb.append(el("tr",{className:"grp"},el("td",{colSpan:3,textContent:h==="\u0000"?"Aggregazioni e altre":partName(X,h)})))}
  tb.append(el("tr",{},el("td",{title:p.descr},dot(blockedPort(n.id,p.i)?"block":o===1?"up":""),el("button",{className:"linkish",textContent:short(p.name),title:"Mostra andamento",on:{click:()=>{openPort=openPort===p.i?null:p.i;details()}}}),p.pvid?el("div",{className:"sub",textContent:"VLAN "+p.pvid}):"",blockedPort(n.id,p.i)?el("div",{className:"blk",textContent:"Bloccata da STP → "+farOf(n,p)+(p.stpv?" (VLAN "+p.stpv.slice(0,8).join(", ")+(p.stpv.length>8?"…":"")+")":"")}):"",t&&(t[2]||t[3])?el("div",{className:"bad",textContent:`${t[2]} errori, ${t[3]} scartati`}):""),
   el("td",{},...who.flatMap((x,i)=>[i?el("br"):"",goTo(N.get(x.o))]),p.alias?el("div",{className:"sub",textContent:p.alias}):""),
   el("td",{className:"num"},t?"↓ "+rate(t[0]):"",el("br"),t?"↑ "+rate(t[1]):"")));
  if(openPort===p.i){const c=el("td",{colSpan:3});c.append(vlanBox(n,p));tb.append(el("tr",{},c));spark(c,n.id,p)}});
 d.append(el("table",{},el("thead",{},el("tr",{},el("th",{textContent:"Porta"}),el("th",{textContent:"Collegato"}),el("th",{className:"num",textContent:"Traffico"}))),tb));
 const free=list.length-[...tb.children].filter(r=>r.children.length===3).length;if(free)d.append(el("p",{className:"hint",textContent:free===1?"1 porta libera non elencata.":free+" porte libere non elencate."}))}
async function spark(c,id,p){let h;try{h=await(await fetch(`/api/history?id=${encodeURIComponent(id)}&if=${p.i}`)).json()}catch(e){return}
 if(h.length<2){c.append(el("span",{className:"sub",textContent:"L'andamento appare dopo qualche rilevazione."}));return}
 const W=330,H=70,m=Math.max(...h.map(x=>Math.max(x[1],x[2])),1),t0=h[0][0],t1=h[h.length-1][0]||t0+1,s=sv("svg",{viewBox:`0 0 ${W} ${H}`,width:"100%",role:"img","aria-label":"Andamento del traffico"});
 const line=(k,color)=>sv("polyline",{points:h.map(x=>((x[0]-t0)/((t1-t0)||1)*W).toFixed(1)+","+(H-3-x[k]/m*(H-8)).toFixed(1)).join(" "),fill:"none",stroke:color,"stroke-width":1.8});
 s.append(sv("line",{x1:0,x2:W,y1:H-2,y2:H-2,stroke:"var(--line)"}),line(1,"var(--accent)"),line(2,"var(--warn)"));
 c.append(s,el("div",{className:"hint"},el("span",{textContent:"↓ ricevuto",style:"color:var(--accent)"})," ",el("span",{textContent:"↑ inviato",style:"color:var(--warn)"}),` · massimo ${rate(m)} · dalle ${new Date(t0*1000).toLocaleTimeString("it-IT",{hour:"2-digit",minute:"2-digit"})}`))}
const ipKey=n=>n.ip?n.ip.split(".").reduce((a,b)=>a*256+ +b,0):1e12;
function devices(){const b=$("#list"),top=b.scrollTop,ns=S.nodes.filter(n=>n.type!=="hub"&&(!hits.length&&!$("#q").value.trim()||hits.includes(n.id))).sort((a,b)=>ipKey(a)-ipKey(b));
 b.replaceChildren(ns.length?el("table",{},el("thead",{},el("tr",{},el("th",{textContent:"Dispositivo"}),el("th",{textContent:"Collegato a"}))),el("tbody",{},...ns.map(n=>{const x=neighbours(n.id).find(x=>x.his!=null)||neighbours(n.id)[0];
 return el("tr",{className:"go",on:{click:()=>pick(n.id,true)}},el("td",{},dot(st(n.id)),el("button",{className:"linkish",textContent:title(n)}),el("div",{className:"sub",textContent:n.ip||n.macs[0]||""})),el("td",{},x?title(N.get(x.o)):"",x&&x.his!=null?el("div",{className:"sub",textContent:"porta "+pname(N.get(x.o),x.his)}):""))}))):el("p",{className:"sub",textContent:"Nessun dispositivo da mostrare."}));b.scrollTop=top}
/* ---------- riquadro in alto a destra: ultimi cambi di stato delle porte ---------- */
let mvOpen=store.get("moves")!=="0",mvSeen=null,mvKey="";
const MOVE={up:["up","accesa"],down:["down","spenta"],block:["block","bloccata da STP"],free:["up","sbloccata da STP"]};
const clock=t=>{const d=new Date(t*1000);return d.toDateString()===new Date().toDateString()?d.toLocaleTimeString("it-IT"):when(t)};
function moves(){const c=S.changes||[],last=c.length?c[c.length-1].t:0;$("#moves").hidden=!S.nodes.length;if(mvSeen===null||mvOpen)mvSeen=last;
 const k=JSON.stringify([mvOpen,mvSeen,c,S.settings?.interval,new Date().toDateString(),S.rev]);if(k===mvKey)return;mvKey=k;
 const fresh=c.filter(e=>e.t>mvSeen).length;$("#mvT").setAttribute("aria-expanded",mvOpen);
 $("#mvT").replaceChildren(el("span",{textContent:"Cambi di porta"}),el("span",{},fresh?el("b",{textContent:fresh===1?"1 nuovo ":fresh+" nuovi "}):"",mvOpen?"−":"+"));
 const b=$("#mvL"),top=b.scrollTop;b.hidden=!mvOpen;
 b.replaceChildren(...(c.length?[...c].reverse().map(e=>{const [col,txt]=MOVE[e.kind]||["",e.kind],head=e.sw+" · porta "+short(e.port)+" "+txt;
  return el("div",{className:"ev"},dot(col),el("div",{},N.has(e.node)?el("button",{className:"linkish",textContent:head,title:"Mostra lo switch",on:{click:()=>pick(e.node,true)}}):el("span",{textContent:head}),
   e.dev||e.alias?el("div",{className:"sub",textContent:[e.dev?(e.kind==="down"?"C'era: ":"Ultimo collegato: ")+e.dev:"",e.alias].filter(Boolean).join(" · ")}):"",
   el("div",{className:"sub",textContent:clock(e.t)+(e.late?" · cambiata prima, mentre non controllavo":"")})))}):
  [el("p",{className:"sub",textContent:"Nessun cambio finora. Controllo le porte degli switch ogni "+(S.settings?.interval||30)+" secondi."})]));b.scrollTop=top}
$("#mvT").onclick=()=>{mvOpen=!mvOpen;store.set("moves",mvOpen?"1":"0");moves()};
function events(){const b=$("#ev"),top=b.scrollTop;b.replaceChildren(...(S.events.length?[...S.events].reverse().map(e=>el("div",{className:"ev"},dot(e.kind),el("time",{textContent:when(e.t)}),e.node&&N.has(e.node)?el("button",{className:"linkish",textContent:e.msg,on:{click:()=>pick(e.node,true)}}):el("span",{textContent:e.msg}))):[el("p",{className:"sub",textContent:"Qui compaiono dispositivi nuovi, spenti o spostati di porta."})]));b.scrollTop=top}
function bar(){const b=$("#bar"),s=S.scan;b.hidden=!s.running&&!s.error&&!note;b.className=s.error&&!note&&!s.running?"err":"";
 if(s.running)b.replaceChildren(el("progress",{max:100,value:s.pct,"aria-label":"Avanzamento"}),el("span",{textContent:s.msg}));else b.replaceChildren(note||s.error||"");
 $("#scan").textContent=s.running?"Interrompi":S.settings?.selected?.length?"Aggiorna mappa":"Cerca switch"}
function counts(){const c={up:0,down:0,o:0};S.nodes.forEach(n=>{if(n.type!=="hub")c[st(n.id)==="up"?"up":st(n.id)==="down"?"down":"o"]++});
 $("#counts").replaceChildren(...(S.nodes.length?[el("span",{title:"Switch letti via SNMP"},S.nodes.filter(isSw).length+" switch"),el("span",{title:"Attivi"},dot("up"),c.up+" attivi"),el("span",{},dot("down"),c.down+" non rispondono"),el("span",{title:"Senza IP noto o che ignorano il ping"},dot(""),c.o+" senza risposta nota")]:[]))}

/* ---------- ricerca ---------- */
function search(){const q=$("#q").value.trim().toLowerCase(),m=q.replace(/[^0-9a-f]/g,"");hits=!q?[]:S.nodes.filter(n=>[n.label,n.name,n.vendor,...(n.guess||[]).map(g=>g.ip),n.descr,n.location,n.note,...n.ips,...n.ports.map(p=>p.alias)].some(v=>v&&v.toLowerCase().includes(q))||(m.length>=4&&/^[0-9a-f:.\-]+$/.test(q)&&n.macs.some(x=>x.replace(/:/g,"").includes(m)))).map(n=>n.id);
 $("#hits").textContent=q?(hits.length||"nessuno"):""}
$("#q").addEventListener("input",()=>{hitAt=-1;search();draw();if(!$("#list").hidden)devices()});
$("#q").addEventListener("keydown",e=>{if(e.key==="Enter"&&hits.length){hitAt=(hitAt+1)%hits.length;pick(hits[hitAt],true)}});

/* ---------- comandi ---------- */
$("#scan").onclick=()=>run(api(S.scan.running?"cancel":"scan"));

/* ---------- clienti ---------- */
const dc=$("#dCli");
async function cliDo(cmd,d,stay){$("#cErr").textContent="";try{if(!stay){fitted=false;sel=null;flip.clear();closePop()}await api(cmd,d);if(stay)await cliList();else dc.close()}catch(e){$("#cErr").textContent=e.message}}
async function cliList(){const l=(await api("clients",{})).list,here=l.some(c=>c.open);
 $("#cT").textContent=l.length?(l.length>1?"Profili salvati":"Profilo salvato"):"Crea il profilo del cliente";
 $("#cSub").textContent=l.length?"Mappa, impostazioni e modifiche si salvano da sole."+(here?"":" Finché non lo apri, non interrogo nulla in rete."):"Mappa, impostazioni e modifiche si salveranno da sole su questo PC. Finché non lo crei, non interrogo nulla in rete.";
 $("#cList").replaceChildren(...l.map(cliRow));$("#cNew").hidden=l.length>0;$("#cNo").hidden=!S.opened;
 const f=l.length?$("#cList .open"):$("#cName");if(f)f.focus()}
function cliRow(c){const row=el("div",{className:"cli"}),btn=(t,k,f)=>el("button",{type:"button",textContent:t,className:k,on:{click:f}});
 const base=()=>row.replaceChildren(el("div",{className:"go"},el("b",{textContent:c.name}),el("span",{className:"sub",textContent:c.open?"aperto":c.last?"mappa del "+new Date(c.last*1000).toLocaleString("it-IT",{day:"numeric",month:"numeric",year:"numeric",hour:"2-digit",minute:"2-digit"}):"senza mappa"})),
  ...(c.open?[]:[btn("Apri","main open",()=>cliDo("open",{client:c.id}))]),btn("Rinomina","",ren),btn("Elimina","",del));
 const ren=()=>{const i=el("input",{value:c.name,maxLength:80,"aria-label":"Nuovo nome"}),ok=()=>cliDo("rename",{client:c.id,name:i.value},true);i.onkeydown=e=>{if(e.key==="Enter"){e.preventDefault();ok()}};row.replaceChildren(i,btn("Salva","main",ok),btn("Annulla","",base));i.focus();i.select()};
 const del=()=>{const no=btn("Annulla","",base);row.replaceChildren(el("div",{className:"go ask",textContent:"Elimino «"+c.name+"» con mappa, impostazioni e modifiche? Non si può annullare."}),btn("Elimina tutto","bad",()=>{if(c.open)S.opened=false;cliDo("forget",{client:c.id},true)}),no);no.focus()};
 base();return row}
async function openCli(){$("#cErr").textContent="";$("#cName").value="";if(!dc.open)dc.showModal();try{await cliList()}catch(e){$("#cErr").textContent=e.message}}
$("#bCli").onclick=openCli;$("#cNo").onclick=()=>dc.close();dc.addEventListener("cancel",e=>{if(!S.opened)e.preventDefault()});dc.addEventListener("close",()=>{if(S.loaded&&!S.opened)openCli()});
$("#cNew").addEventListener("submit",e=>{e.preventDefault();cliDo("new",{name:$("#cName").value})});

/* ---------- scelta degli switch ---------- */
let chosen=new Set();
function openPick(){const f=S.found||[],prev=S.settings?.selected||[];chosen=new Set(prev.length?prev.filter(i=>f.some(x=>x.ip===i)):f.filter(x=>x.switch).map(x=>x.ip));$("#pErr").textContent="";drawPick();if(!$("#dPick").open)$("#dPick").showModal()}
function drawPick(){const f=S.found||[],prev=S.settings?.selected||[],a=f.filter(x=>x.switch),b=f.filter(x=>!x.switch);
 $("#pSub").textContent=f.length?`${a.length} switch con SNMP funzionante in ${S.settings.ranges}. Verranno letti solo quelli selezionati.`:"Non ho ancora cercato gli switch in questa rete.";
 const row=x=>{const c=el("input",{type:"checkbox",checked:chosen.has(x.ip),"aria-label":"Seleziona "+(x.name||x.ip),on:{change:e=>{e.target.checked?chosen.add(x.ip):chosen.delete(x.ip);goLabel()}}});
  return el("tr",{className:"pickrow",on:{click:e=>{if(e.target!==c)c.click()}}},el("td",{},c),el("td",{},el("b",{textContent:x.name||x.ip}),x.missing?el("div",{className:"bad",textContent:"ora non risponde"}):prev.length&&!prev.includes(x.ip)&&x.switch?el("div",{className:"sub",textContent:"non selezionato"}):""),el("td",{textContent:x.ip}),el("td",{className:"wrap",textContent:x.descr.split("\n")[0].slice(0,90)}),el("td",{className:"num",textContent:x.ports||""}),el("td",{className:"mono",textContent:x.mac}),el("td",{className:x.table?"":"bad",textContent:x.table?"sì":"no"}))};
 const table=l=>el("table",{},el("thead",{},el("tr",{},...["","Nome","IP","Modello","Porte","MAC","Tabella MAC"].map((t,i)=>el("th",{textContent:t,className:i===4?"num":""})))),el("tbody",{},...l.map(row)));
 $("#pList").replaceChildren(...(a.length?[table(a)]:[el("p",{className:"sub",textContent:f.length?"Nessuno di questi apparati si presenta come switch.":"Premi Cerca di nuovo per avviare la ricerca."})]),
  ...(b.length?[el("details",{},el("summary",{textContent:`Altri apparati SNMP (${b.length})`}),el("p",{className:"hint",textContent:"Router e firewall sono utili solo per associare gli IP ai MAC: non cambiano i collegamenti."}),table(b))]:[]));goLabel()}
function goLabel(){const n=chosen.size;$("#pGo").textContent=n===1?"Crea la mappa con 1 apparato":`Crea la mappa con ${n} apparati`;$("#pGo").disabled=!n}
$("#pAll").onclick=()=>{(S.found||[]).filter(x=>x.switch).forEach(x=>chosen.add(x.ip));drawPick()};$("#pNone").onclick=()=>{chosen.clear();drawPick()};
$("#pAgain").onclick=()=>{$("#dPick").close();run(api("discover"))};$("#pNo").onclick=()=>$("#dPick").close();
$("#pGo").onclick=async()=>{try{fitted=false;await api("select",{ips:[...chosen]});$("#dPick").close()}catch(e){$("#pErr").textContent=e.message}};
$("#bPick").onclick=$("#ePick").onclick=openPick;

/* ---------- tabella switch / MAC / porta ---------- */
let rows=[];
$("#bTab").onclick=async()=>{try{rows=await(await fetch("/api/tabella")).json()}catch(e){return notice("Non riesco a leggere la tabella.")}
 const sw=[...new Map(rows.map(x=>[x.swip,x.sw])).entries()];$("#tSw").replaceChildren(el("option",{value:"",textContent:"Tutti gli switch"}),...sw.map(([ip,n])=>el("option",{value:ip,textContent:n===ip?ip:n+" ("+ip+")"})));
 const c=N.get(sel);if(c&&sw.some(([ip])=>c.ips.includes(ip)))$("#tSw").value=sw.find(([ip])=>c.ips.includes(ip))[0];
 $("#tQ").value="";drawTab();$("#dTab").showModal()};
function drawTab(){const ip=$("#tSw").value,q=$("#tQ").value.trim().toLowerCase(),hex=q.replace(/[^0-9a-f]/g,""),byMac=hex.length>=4&&/^[0-9a-f:.\-]+$/.test(q);
 const l=rows.filter(x=>(!ip||x.swip===ip)&&(!q||[x.sw,x.port,x.ip,x.name,x.vendor,x.mac].some(v=>v&&v.toLowerCase().includes(q))||byMac&&x.mac.replace(/:/g,"").includes(hex))),max=500;
 $("#tSub").textContent=rows.length?`${l.length} righe su ${rows.length}`+(l.length>max?`, mostro le prime ${max}: usa il filtro o scarica il CSV.`:". La mappa è ricavata solo da questi dati."):"La tabella si riempie quando crei la mappa.";
 $("#tList").replaceChildren(l.length?el("table",{},el("thead",{},el("tr",{},...["Switch","Porta fisica","MAC","VLAN","IP","Nome","Produttore"].map(t=>el("th",{textContent:t})))),el("tbody",{},...l.slice(0,max).map(x=>el("tr",{className:"go",on:{click:()=>{if(x.id&&N.has(x.id)){$("#dTab").close();pick(x.id,true)}}}},el("td",{textContent:x.sw}),el("td",{},el("b",{textContent:x.port})),el("td",{className:"mono",textContent:x.mac}),el("td",{textContent:x.vlan??""}),el("td",{textContent:x.ip}),el("td",{textContent:x.name+(x.isw?" (switch)":"")}),el("td",{textContent:x.vendor}))))):el("p",{className:"sub",textContent:rows.length?"Nessuna riga corrisponde al filtro.":"Nessun dato."}))}
$("#tSw").onchange=$("#tQ").oninput=drawTab;$("#tNo").onclick=()=>$("#dTab").close();$("#tCsv").onclick=()=>save("/api/tabella.csv","tabella_mac.csv");
$("#fit").onclick=fit;$("#zin").onclick=()=>zoom(1.3);$("#zout").onclick=()=>zoom(1/1.3);
$("#tHost").onclick=()=>{setHosts(!layout.full());layout();draw();fit();keep()};
$("#tTraf").onclick=()=>{showTraffic=!showTraffic;store.set("traffic",showTraffic?"1":"0");$("#tTraf").setAttribute("aria-pressed",showTraffic);layout();draw()};
$("#tidy").onclick=()=>run(api("offsets",{reset:true}).then(fit));
$("#theme").onclick=()=>{const t=document.documentElement.dataset.theme==="dark"?"light":"dark";document.documentElement.dataset.theme=t;store.set("theme",t)};
document.documentElement.dataset.theme=store.get("theme")||(matchMedia("(prefers-color-scheme:dark)").matches?"dark":"light");
$("#tTraf").setAttribute("aria-pressed",showTraffic);
const F=$("#fSet"),dlg=$("#dlg");
/* elenchi con una riga per valore: + aggiunge una riga, − la toglie. Il campo nascosto li tiene separati da virgole */
const MANY={ranges:{box:"#mRanges",id:"s1",what:"Rete",ph:"192.168.1.0/24",cut:t=>t.replace(/\s*-\s*/g,"-").split(/[\s,;]+/)},communities:{box:"#mComm",id:"s2",what:"Community",ph:"public",ver:true,cut:t=>t.split(",")}};
/* rows: [testo, versione SNMP]; la versione c'e' solo accanto alle community */
function many(k,rows,at){const m=MANY[k],box=$(m.box);if(!rows.length)rows=[["","2c"]];
 const read=()=>[...box.children].map(r=>[r.querySelector("input").value,r.querySelector("select")?.value]),sync=()=>{const out=new Map();for(const[t,v]of read())for(const x of m.cut(t).map(x=>x.trim()))if(x&&!out.has(x))out.set(x,v);
  F.elements[k].value=[...out.keys()].join(", ");if(m.ver)F.elements.version.value=[...out.values()].join(", ")||read()[0][1]};
 box.replaceChildren(...rows.map(([t,v],i)=>el("div",{},el("input",{id:i?m.id+"_"+i:m.id,value:t,placeholder:i?"":m.ph,autocomplete:"off",spellcheck:false,"aria-label":m.what+" "+(i+1),on:{input:sync}}),
  m.ver?el("select",{value:v,"aria-label":"Versione SNMP della community "+(i+1),on:{change:sync}},el("option",{value:"2c",textContent:"v2c",selected:v!=="1"}),el("option",{value:"1",textContent:"v1",selected:v==="1"})):"",
  rows.length>1?el("button",{type:"button",textContent:"−",title:"Togli","aria-label":"Togli "+m.what.toLowerCase()+" "+(i+1),on:{click:()=>{const r=read();r.splice(i,1);many(k,r,Math.min(i,r.length-1))}}}):"",
  i===rows.length-1?el("button",{type:"button",textContent:"+",title:"Aggiungi","aria-label":"Aggiungi "+m.what.toLowerCase(),on:{click:()=>many(k,[...read(),["","2c"]],rows.length)}}):"")));
 sync();if(at!=null)box.querySelectorAll("input")[at].focus()}
function openSet(){const s=S.settings;for(const k of["ranges","communities","version","interval","rescan"])F.elements[k].value=s[k];for(const[k,v]of Object.entries(s.smtp))k==="on"?F.elements.on.checked=v:F.elements[k].value=v;F.elements.identify.checked=s.identify;F.elements.smtp_password.value="";const vv=s.version.split(",").map(v=>v.trim());for(const k in MANY)many(k,MANY[k].cut(s[k]).map(t=>t.trim()).filter(Boolean).map((t,i)=>[t,vv[i]||vv[0]]));$("#sErr").textContent="";dlg.showModal()}
function diag(ip){openSet();$("#dg").open=true;$("#dOut").hidden=true;$("#dIp").value=ip;if(ip)$("#dGo").click();else $("#dIp").focus()}
$("#dGo").onclick=async()=>{const o=$("#dOut");o.hidden=false;o.textContent="Controllo in corso, può richiedere fino a un minuto.";$("#dGo").disabled=true;try{const v=k=>F.elements[k].value.trim();await api("settings",{ranges:v("ranges"),communities:v("communities"),version:v("version")});o.textContent=(await api("diag",{ip:$("#dIp").value})).text}catch(e){o.textContent=e.message}$("#dGo").disabled=false};
$("#dIp").addEventListener("keydown",e=>{if(e.key==="Enter"){e.preventDefault();$("#dGo").click()}});
async function saveSet(then,msg){const v=k=>F.elements[k].value.trim(),d={identify:F.elements.identify.checked,smtp:{on:F.elements.on.checked}};["ranges","communities","version","interval","rescan"].forEach(k=>d[k]=v(k));["host","port","tls","user","sender","to"].forEach(k=>d.smtp[k]=v(k));if(F.elements.smtp_password.value)d.smtp_password=F.elements.smtp_password.value;
 const e=$("#sErr");e.className="";e.textContent=msg||"";try{await api("settings",d);if(then)await api(then);if(msg)e.textContent="Email inviata.";else dlg.close()}catch(x){e.className="bad";e.textContent=x.message}}
$("#bSet").onclick=$("#eSet").onclick=openSet;$("#sNo").onclick=()=>dlg.close();$("#sOk").onclick=()=>saveSet();$("#sGo").onclick=()=>{fitted=false;saveSet("discover")};$("#mTest").onclick=()=>saveSet("testmail","Invio in corso");
F.addEventListener("submit",e=>{e.preventDefault();saveSet()});
const mb=$("#bExp"),mm=$("#menu>div");mb.onclick=()=>{mm.hidden=!mm.hidden;mb.setAttribute("aria-expanded",!mm.hidden)};
document.addEventListener("click",e=>{if(!e.target.closest("#menu")){mm.hidden=true;mb.setAttribute("aria-expanded",false)}});
function save(url,name){const a=el("a",{href:url,download:name});document.body.append(a);a.click();a.remove()}
function svgText(){const c=map.cloneNode(true),b=bounds,p=24,cs=getComputedStyle(document.documentElement);c.setAttribute("viewBox",`${b.x-p} ${b.y-p} ${b.w+p*2} ${b.h+p*2}`);c.setAttribute("width",b.w+p*2);c.setAttribute("height",b.h+p*2);c.querySelector("#view").removeAttribute("transform");
 c.querySelectorAll("[data-fold]").forEach(x=>x.remove());c.prepend(sv("rect",{x:b.x-p,y:b.y-p,width:b.w+p*2,height:b.h+p*2,fill:"var(--bg)"}));
 return new XMLSerializer().serializeToString(c).replace(/var\((--[\w-]+)\)/g,(_,v)=>cs.getPropertyValue(v).trim()).replace("<svg ",`<svg font-family="Segoe UI, system-ui, sans-serif" `)}
mm.onclick=e=>{const x=e.target.dataset.x;if(!x)return;mm.hidden=true;if(x==="mac")return save("/api/tabella.csv","tabella_mac.csv");if(x==="csv")return save("/api/dispositivi.csv","dispositivi.csv");if(x==="help")return save("/api/assistenza.json","mappalan_assistenza.json");if(!bounds)return notice("Non c'è ancora una mappa da esportare.");if(x==="print"){fit();return print()}
 const u=URL.createObjectURL(new Blob([svgText()],{type:"image/svg+xml"}));if(x==="svg")save(u,"mappa.svg");
 else{const i=new Image();i.onload=()=>{const k=Math.min(2,8000/Math.max(i.width,i.height)),c=el("canvas",{width:i.width*k,height:i.height*k});c.getContext("2d").drawImage(i,0,0,c.width,c.height);c.toBlob(b=>{const v=URL.createObjectURL(b);save(v,"mappa.png");setTimeout(()=>URL.revokeObjectURL(v),5000)})};i.src=u}setTimeout(()=>URL.revokeObjectURL(u),10000)};
document.addEventListener("keydown",e=>{if(e.key==="/"&&!/INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName)){e.preventDefault();$("#q").focus()}});

/* ---------- aggiornamento ---------- */
let timer,busy=null;
function tick(){return busy=(busy||Promise.resolve()).then(load)}
async function load(){clearTimeout(timer);try{const r=await fetch("/api/state?rev="+S.rev);if(r.status===403)throw 403;if(!r.ok)throw 0;const d=await r.json(),fresh=!!d.nodes||JSON.stringify([d.stp,d.oper])!==JSON.stringify([S.stp,S.oper]);if(tick.off){tick.off=false;note=""}
  const news=S.loaded&&d.cid===S.cid&&d.found_at&&d.found_at!==S.found_at&&!d.scan.error;Object.assign(S,d);S.loaded=true;if(news)openPick();if(moves.cid!==S.cid){moves.cid=S.cid;mvSeen=null}$("#bCli").hidden=!S.opened;$("#bCli").textContent=S.client||"Mappa precedente";if(!S.opened&&!dc.open)openCli();
  if(!dragging){if(fresh){if(!fitted&&S.nodes.length>250){showHosts=false;flip.clear()}layout();keep();search()}
   draw();if(!fitted&&S.nodes.length){fitted=true;fit()}}
  if(sel&&!N.has(sel))sel=null;
  drawBig();
  $("#empty").hidden=S.nodes.length>0||S.scan.running;$("#ePick").hidden=!S.found?.length;$("#legend").hidden=!S.nodes.some(isSw);$("#tools").hidden=!S.nodes.length;
  bar();counts();if(!$("#det").hidden)details();if(!$("#list").hidden)devices();if(!$("#ev").hidden)events();moves();
 }catch(e){if(e!==0&&e!==403&&!(e instanceof TypeError))console.error(e);tick.off=true;note=e===403?"MappaLAN è stato riavviato: usa il nuovo collegamento mostrato nella sua finestra.":"Programma non raggiungibile: controlla che MappaLAN sia ancora in esecuzione.";bar()}
 timer=setTimeout(tick,S.scan.running?700:3000)}
addEventListener("resize",()=>{if(bounds)move();drawBig()});tick();
</script>
</body>
</html>
"""

if __name__ == "__main__":
    main()
