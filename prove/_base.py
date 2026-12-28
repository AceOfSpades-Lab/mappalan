"""Percorsi e browser comuni a tutte le prove."""
import os, sys, tempfile
QUI = os.path.dirname(os.path.abspath(__file__))
RADICE = os.path.dirname(QUI)
PROGRAMMA = os.path.join(RADICE, "mappalan.py")
RETE_DEMO = os.path.join(QUI, "rete_demo.py")          # il programma avviato su una rete inventata
TMP = os.path.join(tempfile.gettempdir(), "mappalan_prove").replace("\\", "/")
os.makedirs(TMP, exist_ok=True)
sys.path[:0] = [QUI, RADICE]
# usa il Chrome gia' installato; --no-sandbox serve solo a root su Linux
CHROME = dict(channel="chrome", args=["--no-sandbox"] if hasattr(os, "geteuid") and os.geteuid() == 0 else [])
for s in (sys.stdout, sys.stderr):
    s.reconfigure(encoding="utf-8", errors="replace")
