# MappaLAN

Mappa la topologia fisica di una rete locale leggendo via SNMP la tabella MAC degli switch che scegli.

![Mappa della rete con switch, dispositivi e cavi bloccati da Spanning Tree](immagini/mappa.png)

Trova da sola i collegamenti fra gli switch e i dispositivi collegati a ogni porta, segnala i cavi bloccati da Spanning Tree e mostra le VLAN di ogni porta. È un solo programma, senza installazione, che si usa dal browser.

![Filmato: dal profilo del cliente alla mappa](immagini/primi-passi.gif)

*Dal primo avvio alla mappa. Tutte le immagini mostrano una rete inventata, che non fa parte del programma.*

**Indice:** [Prerequisiti](#prerequisiti) · [Avvio](#avvio-su-windows-a-64-bit) · [Uso](#uso) · [Funzioni](#funzioni) · [Se qualcosa non va](#se-qualcosa-non-va) · [Avvertenze](#avvertenze)

## Prerequisiti

| | Serve? | A cosa |
|---|---|---|
| PC Windows a 64 bit nella rete da mappare | **Sì** | esegue il programma e apre la mappa nel browser |
| Internet al primo avvio e agli aggiornamenti | **Sì** | scarica programma e Python |
| Switch gestiti con **SNMP v1 o v2c** in sola lettura | **Sì** | la mappa nasce dalle loro tabelle MAC |
| Porta **UDP 161** aperta dal PC agli switch | **Sì** | è la porta di SNMP |
| **Spanning Tree** attivo sugli switch | No, consigliato | mostra i cavi di riserva bloccati |
| LLDP o CDP | No | non vengono usati |

SNMP v3 non è supportato. Gli switch non gestiti, o con SNMP spento, non si possono leggere: MappaLAN ne deduce la presenza quando può.

### 1. Attivare SNMP sugli switch

Su ogni switch servono tre cose:

1. **SNMP attivo**, versione v2c (o v1).
2. **Una community in sola lettura.** Sceglila tu, evita `public`: v1 e v2c la trasmettono in chiaro.
3. **Il PC autorizzato.** Se lo switch limita gli IP che possono interrogarlo, aggiungi quello del PC con MappaLAN, senza togliere quelli già presenti, per esempio del monitoraggio.

Negli esempi la community è `LETTURA-RETE` e il PC è `192.168.1.50`: sostituiscili con i tuoi. I comandi possono cambiare secondo modello e firmware.

<details>
<summary><b>HP ProCurve e Aruba (ArubaOS-Switch)</b></summary>

```
configure
snmp-server community "LETTURA-RETE" operator restricted
write memory
```

`restricted` vuol dire sola lettura. Per controllare: `show snmp-server`.
</details>

<details>
<summary><b>HP OfficeConnect 1820, 1920 e altri switch con sola interfaccia web</b></summary>

Cerca il menu **SNMP** e la tabella delle community, poi aggiungi una riga con community, IP del PC e accesso in **sola lettura** (*Read only* o *DefaultRead*). Applica e **salva la configurazione**, altrimenti al riavvio può andare persa. Le righe dei *trap* non servono.
</details>

<details>
<summary><b>MikroTik</b></summary>

```
/snmp community add name=LETTURA-RETE addresses=192.168.1.50/32 read-access=yes write-access=no
/snmp set enabled=yes
```

Se il firewall filtra la catena `input`, deve lasciar passare UDP 161 dall'IP del PC. Se esiste ancora la community `public`, limitane gli indirizzi.
</details>

<details>
<summary><b>Cisco IOS</b></summary>

```
configure terminal
access-list 10 permit host 192.168.1.50
snmp-server community LETTURA-RETE RO 10
end
write memory
```

Controlla prima che la lista 10 non sia già usata per altro.
</details>

Per verificare uno switch: in MappaLAN apri **Impostazioni → Diagnosi di uno switch** e scrivi il suo IP.

### 2. Spanning Tree (facoltativo)

La mappa funziona anche senza. Se però Spanning Tree è attivo, MappaLAN mostra anche i **cavi di riserva bloccati**, che nelle tabelle MAC non compaiono: fumetto arancione sullo switch e linea gialla fino all'altro capo.

È consigliato anche per la rete stessa: senza, un cavo collegato per errore può creare un anello e bloccare tutto.

| Marca | Vedere se è attivo |
|---|---|
| HP ProCurve, Aruba | `show spanning-tree` |
| HP 1920 e simili (Comware) | `display stp brief` |
| MikroTik | `/interface bridge print`, voce `protocol-mode`: `none` vuol dire spento |
| Cisco | `show spanning-tree` |

> **Attenzione:** non accenderlo durante il lavoro solo per avere la mappa. Attivarlo può interrompere la rete per qualche decina di secondi, o bloccare un cavo diverso da quello che ti aspetti. Fallo in una finestra di manutenzione e decidi prima quale switch deve essere la radice, di solito quello centrale.

### 3. IP e nomi dei dispositivi

Gli IP vengono dalle tabelle ARP del PC e degli apparati che selezioni. Se i dispositivi stanno su altre reti, seleziona anche lo switch o il router che fa da gateway, se risponde a SNMP: altrimenti di quei dispositivi vedi solo il MAC.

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

## Avvio con l'eseguibile

Scarica [MappaLAN.exe](https://github.com/AceOfSpades-Lab/mappalan/releases/latest/download/MappaLAN.exe) e fai doppio clic: è un file unico, con dentro Python e il programma. Usa le stesse mappe e impostazioni del comando PowerShell, in `%LOCALAPPDATA%\MappaLAN`. Per chiuderlo premi Ctrl+C nella sua finestra.

- **Non è firmato:** al primo avvio Windows può mostrare "PC protetto da Windows". Scegli **Ulteriori informazioni → Esegui comunque**. Alcuni antivirus possono segnalarlo o bloccarlo: in quel caso usa il comando PowerShell.
- **Non si aggiorna da solo:** per una versione nuova scaricalo di nuovo.
- **Impronta SHA-256:** è scritta nella [pagina della versione](https://github.com/AceOfSpades-Lab/mappalan/releases/latest). Si confronta con `Get-FileHash MappaLAN.exe`.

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
4. La mappa si apre con i soli switch. **Host** apre o chiude i dispositivi di tutti gli switch; il **+** accanto a uno switch apre l'elenco dei suoi in un riquadro sopra la mappa. Clic su una porta per le sue VLAN, clic su uno switch per i dettagli, un secondo clic per ingrandirlo con i nomi dentro le porte; un altro clic e torna la mappa.
   Trascina uno switch per spostarlo con i suoi dispositivi: i cavi verso gli altri switch lo seguono. **Riordina** rimette tutto a posto.
5. **Cerca** in alto trova un apparato per nome, IP, MAC o nota: il risultato ha un alone giallo e il resto della mappa si schiarisce. Se è nascosto, lo switch a cui è collegato dice quanti ne ha trovati; con Invio si apre il suo elenco.
6. **Cambi di porta**, in alto a destra: le porte degli switch che si accendono, si spengono o vengono bloccate da Spanning Tree, con ora e dispositivo collegato. Un cambio più breve dell'intervallo di controllo (30 secondi, si cambia nelle impostazioni) può sfuggire.

## Funzioni

### Mappa con i dispositivi

Switch, dispositivi e porte di ogni collegamento. In arancione le porte bloccate da Spanning Tree, con l'altro capo del cavo. Il disegno delle porte segue il frontale vero dello switch.

![Mappa con switch e dispositivi](immagini/mappa.png)

### Solo gli switch

**Host** nasconde tutti i dispositivi, il **+** accanto a uno switch apre l'elenco dei suoi in un riquadro, senza spostare la mappa, comprese le porte accese dove non si vede nessun dispositivo e quelle verso gli altri switch. Con un clic su uno switch vedi a destra stato, porte, dispositivi collegati e traffico.

![Mappa con i soli switch e i dettagli di uno](immagini/solo-switch.png)

### Gateway

Il gateway impostato sul PC si riconosce dal MAC e ha il suo riquadro, con un cavo per ogni porta di switch a cui è collegato. I cavi viaggiano vicini e si aprono accanto allo switch, dove si legge il nome di ogni porta. Le altre interfacce si trovano cercando i 12 MAC prima e dopo il suo. Alla prima mappa lo switch del gateway è quello da cui parte il disegno.

Se i firewall sono due in coppia (HA) compare anche il **Gateway in stand-by**. Le sue porte che non trasmettono sono tratteggiate, con un punto interrogativo dopo il nome, oppure elencate nei dettagli come da verificare.

![Gateway e gateway in stand-by con i loro cavi](immagini/gateway.png)

### Ricerca

Chi viene trovato ha un alone giallo e il resto della mappa si schiarisce. Se i dispositivi sono nascosti, ogni switch dice quanti ne ha.

![Ricerca di un dispositivo: gli switch che lo contengono sono evidenziati](immagini/ricerca.png)

### Switch da sistemare come vuoi

Trascina uno switch: i cavi lo seguono, cambiano lato e non si sovrappongono. Le posizioni restano salvate, anche se poi aggiungi o togli uno switch. **Riordina** rimette tutto a posto.

![Filmato: gli switch si spostano e i cavi li seguono](immagini/sposta-switch.gif)

### Switch ingrandito e VLAN delle porte

Il primo clic mostra i dettagli, il secondo ingrandisce lo switch con i nomi dentro le porte. Un clic su una porta mostra le sue VLAN.

![Filmato: switch ingrandito e VLAN di una porta](immagini/switch-e-porte.gif)

![Switch ingrandito al centro della finestra](immagini/switch-grande.png)

**VLAN di una porta**, untagged e tagged, con velocità e altro capo del collegamento:

![Riquadro con le VLAN di una porta](immagini/vlan-porta.png)

### Cambi di porta

In alto a destra: le porte che si accendono, si spengono o vengono bloccate, con ora e dispositivo collegato. Un clic su una riga seleziona lo switch.

![Filmato: un cavo staccato compare nei cambi di porta](immagini/cambi-di-porta.gif)

![Riquadro dei cambi di porta sulla mappa](immagini/cambi-di-porta.png)

### Traffico

**Traffico** mostra quanto passa su ogni collegamento: più è spessa la linea, più traffico c'è.

![Traffico sui collegamenti fra switch](immagini/traffico.png)

### Reti e community

Con **+** aggiungi altre reti e altre community, ognuna con la sua versione (v2c o v1): su ogni switch viene usata quella che funziona. MappaLAN prova prima la versione scelta, poi l'altra.

![Impostazioni con più reti da analizzare](immagini/impostazioni.png)

### Scelta degli switch

Dopo la ricerca scegli quali usare fra quelli che rispondono a SNMP.

![Elenco degli switch trovati](immagini/scelta-switch.png)

### Tabella MAC

I dati da cui nasce la mappa, con filtro ed esportazione in CSV.

![Tabella MAC di uno switch](immagini/tabella-mac.png)

### Esportazione e tema scuro

**Esporta** salva la mappa in PNG o SVG, la stampa, o salva dispositivi e tabella MAC in CSV. **Tema** passa a quello scuro.

![Mappa con il tema scuro](immagini/mappa-scura.png)

## Se qualcosa non va

| Problema | Cosa controllare |
|---|---|
| Uno switch non compare | Community identica, maiuscole comprese; IP del PC autorizzato sullo switch; UDP 161 non bloccata da un firewall o fra VLAN. **Impostazioni → Diagnosi di uno switch** aiuta a capire quale dei tre |
| Compare uno "Switch non gestito" | Su quella porta ci sono più dispositivi: può essere uno switch non gestito, un access point, un telefono con un PC dietro o un server con macchine virtuali |
| Mancano dei dispositivi | Le tabelle MAC dimenticano dopo pochi minuti chi non trasmette: ripeti **Aggiorna mappa** quando sono accesi |
| Un dispositivo ha solo il MAC | È su un'altra rete: vedi [IP e nomi](#3-ip-e-nomi-dei-dispositivi) |
| Nessun cavo giallo | Non ci sono porte bloccate, oppure Spanning Tree è spento |

## Avvertenze

Usalo solo su reti che amministri. Il file `mappalan_dati.json` e la cartella `clienti` contengono le community in chiaro: non pubblicarli.

La pagina si apre solo dal collegamento completo mostrato nella finestra del programma, che cambia a ogni avvio: così gli altri utenti dello stesso PC non vedono mappa e community.
