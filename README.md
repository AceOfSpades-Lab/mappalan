# MappaLAN

Mappa la topologia fisica di una rete locale leggendo via SNMP la tabella MAC degli switch che scegli.

![Mappa della rete con switch, dispositivi e cavi bloccati da Spanning Tree](immagini/mappa.png)

## Avvio su Windows a 64 bit

In PowerShell, senza diritti di amministratore:

```powershell
irm https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/main/avvia.ps1 | iex
```

Al primo avvio scarica Python da python.org (circa 12 MB). Di programma e Python controlla l'impronta SHA-256 prima di usarli. Non installa nulla: programma, mappe e impostazioni stanno in `%LOCALAPPDATA%\MappaLAN`.

Per non lasciare nulla sul PC, nemmeno il profilo, chiudendo poi con Ctrl+C (vale solo per quell'avvio):

```powershell
$env:MAPPALAN_TEMP = 1; irm https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/main/avvia.ps1 | iex
```

Per usare un'altra versione: `$env:MAPPALAN_REF = 'v3.6'` prima del comando (senza controllo dell'impronta).

Per eseguire sempre e solo una versione che hai già verificato, metti nel collegamento il codice del commit al posto di `main`: quel contenuto non può più cambiare.

## Avvio con Python già installato

```
python mappalan.py
```

Richiede Python 3.8 o successivo, nessuna dipendenza.

## Uso

0. **Crea il profilo del cliente** scrivendone il nome: da lì in poi mappa, impostazioni e modifiche si salvano da sole su quel PC. Al riavvio ritrovi il profilo, da aprire, rinominare o eliminare. Finché non lo apri, il programma non interroga nulla.
1. **Impostazioni**: indirizzi da analizzare e community SNMP (v1 o v2c, sola lettura). Con **+** aggiungi altre reti e altre community.
2. **Cerca switch**, poi seleziona quelli da usare.
3. **Crea la mappa**. In **Tabella MAC** trovi i dati da cui è ricavata.
4. **Host** apre o chiude i dispositivi di tutti gli switch; il **+** accanto a uno switch apre solo i suoi. Clic su una porta per le sue VLAN, clic su uno switch per i dettagli, un secondo clic per ingrandirlo con i nomi dentro le porte; un altro clic e torna la mappa.
   Trascina uno switch per spostarlo con i suoi dispositivi: i cavi verso gli altri switch lo seguono. **Riordina** rimette tutto a posto.
5. **Cambi di porta**, in alto a destra: le porte degli switch che si accendono, si spengono o vengono bloccate da Spanning Tree, con ora e dispositivo collegato. Un cambio più breve dell'intervallo di controllo (30 secondi, si cambia nelle impostazioni) può sfuggire.

## Immagini

Le immagini mostrano una rete inventata, che non fa parte del programma.

**Switch ingrandito**: secondo clic sullo switch, i nomi sono dentro le porte.

![Switch ingrandito al centro della finestra](immagini/switch-grande.png)

**VLAN di una porta**: clic sul nome della porta per vedere VLAN untagged e tagged.

![Riquadro con le VLAN di una porta](immagini/vlan-porta.png)

**Scelta degli switch** trovati con SNMP funzionante.

![Elenco degli switch trovati](immagini/scelta-switch.png)

**Tabella MAC**: i dati da cui nasce la mappa, esportabili in CSV.

![Tabella MAC di uno switch](immagini/tabella-mac.png)

**Tema scuro**

![Mappa con il tema scuro](immagini/mappa-scura.png)

## Avvertenze

Usalo solo su reti che amministri. Il file `mappalan_dati.json` e la cartella `clienti` contengono le community in chiaro: non pubblicarli.

La pagina si apre solo dal collegamento completo mostrato nella finestra del programma, che cambia a ogni avvio: così gli altri utenti dello stesso PC non vedono mappa e community.
