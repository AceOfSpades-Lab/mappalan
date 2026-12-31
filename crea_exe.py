"""Crea exe/MappaLAN.exe, un file unico con dentro Python e il programma. Non firmato.
Da lanciare su Windows dopo build.py. La prima volta prepara PyInstaller in exe/ambiente."""
import hashlib, os, pathlib, re, shutil, subprocess, sys, venv

R = pathlib.Path(__file__).resolve().parent
E = R / "exe"
PYINSTALLER = "pyinstaller==6.16.0"

if os.name != "nt":
    sys.exit("L'exe si crea solo su Windows.")
version = re.search(r'^VERSION = "([\d.]+)"', (R / "mappalan.py").read_text(encoding="utf-8"), re.M).group(1)
E.mkdir(exist_ok=True)
py = E / "ambiente" / "Scripts" / "python.exe"
if not py.exists():
    venv.create(E / "ambiente", with_pip=True)
subprocess.run([str(py), "-m", "pip", "install", "-q", "--disable-pip-version-check", PYINSTALLER], check=True)

nums = ([int(x) for x in version.split(".")] + [0] * 4)[:4]
info = E / "versione.txt"
info.write_text("""VSVersionInfo(ffi=FixedFileInfo(filevers=%r, prodvers=%r, mask=0x3f, flags=0, OS=0x40004, fileType=1, subtype=0, date=(0, 0)),
 kids=[StringFileInfo([StringTable('041004B0', [StringStruct('FileDescription', 'MappaLAN'), StringStruct('ProductName', 'MappaLAN'),
  StringStruct('FileVersion', %r), StringStruct('ProductVersion', %r), StringStruct('OriginalFilename', 'MappaLAN.exe')])]),
  VarFileInfo([VarStruct('Translation', [0x0410, 1200])])])
""" % (tuple(nums), tuple(nums), version, version), encoding="utf-8")
# senza UPX: gli eseguibili compressi vengono segnalati piu' spesso dagli antivirus
subprocess.run([str(py), "-m", "PyInstaller", "--onefile", "--console", "--noupx", "--noconfirm", "--clean", "--log-level", "WARN",
                "--name", "MappaLAN", "--paths", str(R), "--icon", str(R / "sorgenti" / "mappalan.ico"), "--version-file", str(info),
                "--distpath", str(E), "--workpath", str(E / "lavoro"), "--specpath", str(E), str(R / "sorgenti" / "avvio_exe.py")], check=True)
shutil.rmtree(E / "lavoro", ignore_errors=True)
out = E / "MappaLAN.exe"
data = out.read_bytes()
print("MappaLAN.exe %s, %.1f MB\nSHA-256 %s" % (version, len(data) / 1e6, hashlib.sha256(data).hexdigest()))
