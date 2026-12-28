"""Unisce i sorgenti: crea mappalan.py e avvia.ps1 (con versione e impronta SHA-256)."""
import hashlib, pathlib, re

R = pathlib.Path(__file__).resolve().parent
S = R / "sorgenti"


def text(name):
    return (S / name).read_text(encoding="utf-8").replace("\r\n", "\n")


core = text("core.py")
out = core.replace("@@OUI@@", text("oui.b85")).replace("@@PAGE@@", text("page.html")).encode()
version = re.search(r'^VERSION = "([\d.]+)"', core, re.M).group(1)
assert "Versione " + version in text("page.html"), "La versione in page.html non corrisponde a VERSION in core.py"
(R / "mappalan.py").write_bytes(out)
(R / "avvia.ps1").write_bytes(text("avvia.tpl").replace("@@VER@@", version).replace("@@SHA@@", hashlib.sha256(out).hexdigest()).encode())
print("MappaLAN", version, "creata")
