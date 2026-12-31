"""Avvio di MappaLAN.exe: stessa cartella dati del comando PowerShell, e la finestra resta aperta se c'e' un errore."""
import os
import sys
import traceback

import mappalan

if __name__ == "__main__":
    base = os.path.join(os.environ.get("LOCALAPPDATA") or os.path.expanduser("~"), "MappaLAN")
    if not any(a == "--dati" or a.startswith("--dati=") for a in sys.argv[1:]):
        os.makedirs(base, exist_ok=True)
        sys.argv[1:1] = ["--dati", os.path.join(base, "mappalan_dati.json")]
        print("MappaLAN %s\nMappe e impostazioni in %s. Per chiudere premi Ctrl+C.\nSe Windows chiede l'accesso alla rete, consentilo: serve a trovare gli switch." % (mappalan.VERSION, base), flush=True)
    try:
        mappalan.main()
    except SystemExit as e:
        if e.code not in (None, 0):
            if isinstance(e.code, str):
                print("\n" + e.code, file=sys.stderr)
            if len(sys.argv) <= 3 and sys.stdin and sys.stdin.isatty():
                input("\nMappaLAN non avviato. Forse e' gia' aperto? Premi Invio per chiudere.")
            sys.exit(1)
    except Exception:
        traceback.print_exc()
        if sys.stdin and sys.stdin.isatty():
            input("\nPremi Invio per chiudere.")
        sys.exit(1)
