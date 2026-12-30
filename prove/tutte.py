"""Esegue tutte le prove. Uso: python prove/tutte.py [nome ...]   Le uscite complete vanno in risultati/."""
import _base
import os, subprocess, sys, time

P = _base.PROGRAMMA
PROVE = {   # nome: (argomenti, testi che devono comparire)
    "reti_casuali": ([P, "100"], []), "reti_casuali mt stp bcast": ([P, "100", "mt", "stp", "bcast"], []),
    "selezione_parziale": ([P, "150"], []), "reti_separate": ([P, "300"], []), "reti_separate senza arp": ([P, "300", "no"], []), "seconda_lettura": ([], ["smentito | errore: no", "non gestiti fra switch: 0"]),
    "udp_difficile": ([P, "0.15"], []), "ricerca_snmp": ([], ["nessun SNMP -> None", "mescolati: 0 su 25"]),
    "sicurezza": ([], []), "rete_grande_calcolo": ([], ["attesi 119"]),
    "gateway": ([], ["tutto giusto"]), "ip_probabile": ([], ["tutto giusto"]), "fascio_gateway": ([], ["tutto giusto"]), "interfaccia": ([], ["switch sulla mappa"]), "clienti": ([], ["tutto giusto"]), "vlan": ([], ["chiuso con Esc: True"]),
    "pulsante_host": ([], ["fermo: True"]), "elenco_dispositivi": ([], ["tutto giusto"]), "porte_mute": ([], ["tutto giusto"]), "porta_in_attesa": ([], ["tutto giusto"]), "vlan_mobile": ([], ["tutto giusto"]), "stp_aggregati": ([], ["tutto giusto"]), "cambi_porte": ([], ["tutto giusto"]), "porte_mancanti": ([], ["tutto giusto"]), "cavi_aggiornati": ([], ["tutto giusto"]), "posizioni_ferme": ([], ["tutto giusto"]), "connettori": ([], ["tutto giusto"]), "stp_altro_capo": ([], ["tutto giusto"]), "piu_reti": ([], ["tutto giusto"]), "vlan_scambiate": ([], ["tutto giusto"]), "switch_grande": ([], ["tutto giusto"]), "linee_squadrate": ([], ["storte: 0 | sotto gli switch: 0"]), "rete_grande_ui": ([], ["aperti all'avvio: 0", "Host: 280"]), "ordine_porte": ([], ["CRS354"]),
}
# su Windows: file letti in UTF-8 e uscita scritta subito, altrimenti os._exit() la perde
AMBIENTE = dict(os.environ, PYTHONUTF8="1", PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8")
out = os.path.join(_base.RADICE, "risultati")
os.makedirs(out, exist_ok=True)
bad = 0
for name, (args, need) in PROVE.items():
    if sys.argv[1:] and name.split()[0] not in sys.argv[1:]:
        continue
    t = time.time()
    try:
        r = subprocess.run([sys.executable, os.path.join(_base.QUI, name.split()[0] + ".py"), *args], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=400, env=AMBIENTE)
        text, code = r.stdout + r.stderr, r.returncode
    except subprocess.TimeoutExpired as e:
        text, code = "TEMPO SCADUTO\n" + str(e.stdout or ""), 1
    with open(os.path.join(out, name.replace(" ", "_") + ".txt"), "w", encoding="utf-8") as f:
        f.write(text)
    why = "errore" if code else "errore nella pagina" if "PAGEERR" in text else next(("manca: " + n for n in need if n not in text), "")
    bad += bool(why)
    last = [x for x in text.strip().splitlines() if x.strip()][-1:] or [""]
    print("%-28s %-8s %4.0f s  %s" % (name, "ERRORE" if why else "ok", time.time() - t, why or last[0][:110]), flush=True)
print("Prove non riuscite: %d" % bad)
sys.exit(bool(bad))
