# MappaLAN

Mappa la topologia fisica di una rete locale leggendo via SNMP la tabella MAC degli switch che scegli.

## Avvio su Windows a 64 bit

In PowerShell, senza diritti di amministratore:

```powershell
irm https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/main/avvia.ps1 | iex
```

Al primo avvio scarica Python da python.org (circa 11 MB) e ne controlla la firma. Non installa nulla: programma, mappa e impostazioni stanno in `%LOCALAPPDATA%\MappaLAN`.

Per non lasciare nulla sul PC, chiudendo poi con Ctrl+C:

```powershell
$env:MAPPALAN_TEMP = 1; irm https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/main/avvia.ps1 | iex
```

Per usare una versione precisa: `$env:MAPPALAN_REF = 'v3.0'` prima del comando.

## Avvio con Python già installato

```
python mappalan.py
python mappalan.py --demo
```

Richiede Python 3.8 o successivo, nessuna dipendenza.

## Uso

1. **Impostazioni**: indirizzi da analizzare e community SNMP (v1 o v2c, sola lettura).
2. **Cerca switch**, poi seleziona quelli da usare.
3. **Crea la mappa**. In **Tabella MAC** trovi i dati da cui è ricavata.

Usalo solo su reti che amministri. Il file `mappalan_dati.json` contiene la community in chiaro: non pubblicarlo.
