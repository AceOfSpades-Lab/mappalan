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


OUI = """@@OUI@@"""

PAGE = r"""@@PAGE@@"""

if __name__ == "__main__":
    main()
