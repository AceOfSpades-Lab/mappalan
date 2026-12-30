"""IP probabile di uno switch non gestito: si propone solo se il MAC e' di un produttore di switch."""
import _base
import mappalan as m
ok = True


def proposto(mac, nome="", tipo="host", titolo="Smart managed switch GS-2410", noti="02:00:00:00:00:01"):
    """Un dispositivo dietro uno switch non gestito, con tutti gli altri indizi a favore."""
    nodo = lambda i, t, ip, mac, **k: dict(dict(id=i, type=t, name="", ip=ip, ips=[ip], macs=[mac] if mac else [], descr="", snmp=False, ports=[]), **k)
    nodi = {"s": nodo("s", "switch", "192.168.10.2", noti, snmp=True), "h": nodo("h", "hub", "", ""),
            "x": nodo("x", tipo, "192.168.10.9", mac, name=nome), "y": nodo("y", "host", "", "02:00:00:00:00:05")}
    cavi = [dict(a="s", ap=1, b="h", bp=None, approx=False), dict(a="h", ap=None, b="x", bp=None, approx=False), dict(a="h", ap=None, b="y", bp=None, approx=False)]
    vede = lambda ip: dict(web=dict(title=titolo, text=titolo), ssh="SSH", telnet=True, desktop=False, printer=False, camera=False, v3=False)
    m.find_hidden(nodi, cavi, vede, lambda f, xs: [f(x) for x in xs])
    return [g["ip"] for g in nodi["h"]["guess"]]


SI, NO = ["192.168.10.9"], []
for cosa, avuto, atteso in (
        ("VMware", proposto("00:50:56:11:22:33", "esx1"), NO), ("VMware senza nome", proposto("00:50:56:11:22:33"), NO),
        ("QNAP", proposto("24:5e:be:11:22:33"), NO), ("PC Intel", proposto("00:1b:21:11:22:33"), NO),
        ("MAC privato", proposto("02:11:22:33:44:55"), NO), ("produttore non noto", proposto("fc:ff:ff:11:22:33"), NO),
        ("TP-Link", proposto("00:31:92:11:22:33"), SI), ("FS", proposto("64:9d:99:11:22:33"), SI),
        ("Fortinet", proposto("00:09:0f:11:22:33"), SI),
        ("server ESXi con scheda HP", proposto("d0:67:26:11:22:33", "esx1", titolo="Benvenuto"), NO),
        ("switch HP", proposto("d0:67:26:11:22:33", "sw-uffici"), SI),
        ("stesso prefisso di uno switch noto", proposto("24:5e:be:11:22:33", noti="24:5e:be:aa:bb:cc"), SI),
        ("risponde a SNMP come switch", proposto("fc:ff:ff:11:22:33", tipo="switch"), SI)):
    ok &= avuto == atteso
    print("ok " if avuto == atteso else "NO ", cosa, avuto)
print("tutto giusto" if ok else "SBAGLIATO")
