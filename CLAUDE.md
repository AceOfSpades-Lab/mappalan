# MappaLAN

Programma in stile LanTopoLog 2: legge via SNMP gli switch scelti dall'utente e disegna la topologia fisica in una pagina web locale. Un solo file Python senza librerie esterne (Python 3.8 o successivo), usato da un tecnico nelle reti dei clienti, su Windows, con:

    irm https://raw.githubusercontent.com/AceOfSpades-Lab/mappalan/main/avvia.ps1 | iex

Con l'utente (Michele, tecnico IT) si parla in **italiano**, in breve. Anche interfaccia, messaggi e commenti sono in italiano.

## File

- `sorgenti/core.py`: motore SNMP, topologia, server web. Qui sta `VERSION`.
- `sorgenti/page.html`: interfaccia (JavaScript e SVG senza librerie). Riporta "Versione X.Y".
- `sorgenti/avvia.tpl`: modello di `avvia.ps1`. `sorgenti/oui.b85`: produttori dei MAC, compressi.
- `mappalan.py` e `avvia.ps1` sono **generati** da `python build.py`: non modificarli a mano.
- `crea_exe.py`: crea `exe/MappaLAN.exe` (PyInstaller, non firmato; `exe/` e' esclusa da git) partendo da `sorgenti/avvio_exe.py`, che usa la stessa cartella dati del comando PowerShell. Icona: `sorgenti/mappalan.ico`. Prova: `eseguibile`, a parte da `tutte.py`.
- `prove/`: prove. `prove/rete_demo.py` contiene la rete inventata e avvia il programma su di essa; `prove/immagini.py` ne ricava le immagini del README e `prove/filmati.py` i filmati GIF (serve `pip install pillow`; le GIF si vedono direttamente nella pagina di GitHub, gli MP4 no).

## Regole dell'utente

1. **Mai pubblicare senza il suo si'**: dopo ogni modifica si mostra prima un esempio di come viene (foto, o video se c'e' movimento, con la rete inventata), poi si chiede se pubblicare su GitHub (repository `AceOfSpades-Lab/mappalan`, pubblico) e si aspetta la risposta. Vale ogni volta, anche per le correzioni piccole: un si' vale solo per quella modifica. Non si pubblica se le prove falliscono.
2. **Mai dati di clienti nel repository**: nomi, IP, community, mappe, CSV, immagini di reti vere. File del genere solo in `privato/`, esclusa da git. Le immagini si fanno solo con `prove/rete_demo.py`.
3. La topologia si ricava **solo** dalla tabella MAC (switch, MAC, porta fisica) degli switch selezionati. Niente LLDP o CDP.
4. Gli switch si scelgono da un elenco di quelli trovati con SNMP funzionante.
5. Porte bloccate da STP: fumetto arancione sopra lo switch, con porta e altro capo. Linee gialle tutte dello stesso spessore, che partono dal lato piu' comodo verso l'altro switch (anche dal fumetto), non passano mai sotto uno switch né rientrano in quello di partenza. **Tutte le linee, di ogni colore, sono squadrate**: solo tratti orizzontali e verticali, angoli vivi.
6. Le porte sono disegnate nell'ordine del frontale vero, non in quello SNMP.
7. **Host** apre o chiude i dispositivi di tutti gli switch; il **+** accanto a uno switch mostra solo i suoi, in un riquadro bianco sopra la mappa (`openDevs`), senza spostare nulla. L'elenco comprende le porte accese dove lo switch non vede nessun MAC (`silent`) e i cavi verso gli altri switch (`cables`); il numero del + conta solo dispositivi e porte mute. Prove: `elenco_dispositivi`, `porte_mute`. La mappa si apre **sempre con i soli switch**, in ogni rete; se si accende Host la scelta resta nel browser, tranne sopra i 250 apparati. Prova: `pulsante_host`.
   Ricerca: alone giallo sul trovato, tutto il resto schiarito; se e' nascosto, l'alone e il conto ("2 trovati") stanno sul suo switch e la riga nell'elenco e' gialla. Prova: `elenco_dispositivi`.
8. Clic su una porta: popup con VLAN untagged e tagged. **Primo clic su uno switch**: solo selezione e dettagli. **Secondo clic sullo stesso switch**: si ingrandisce al centro con i nomi dentro le porte; un altro clic e tutto torna come prima.
9. Il programma si lancia dal PC di ogni cliente: **un solo profilo per PC**. Si crea con il nome del cliente, ogni modifica si salva da sola, al riavvio si ritrova il profilo da aprire, rinominare o eliminare. Niente "Usa senza salvare" né secondo profilo; più profili si vedono solo se creati da versioni vecchie. Prima di aprirlo non si interroga nulla in rete.
10. Non chiedere mai password o token. Incollare tabelle ARP o leggere SNMP dal firewall: accantonato per prudenza, non proporlo come attivo.
11. **Programma autonomo, senza dati finti**: niente rete demo, pulsanti demo o nomi inventati in `sorgenti/`. Stanno solo in `prove/`.
12. Riquadro **Cambi di porta** in alto a destra sulla mappa, riducibile: ogni porta di switch che si accende, si spegne o viene bloccata da STP.
13. Ogni switch gestito si trascina da solo, con i suoi dispositivi. **Fra switch gestiti** ogni cavo, **grigio, giallo o blu**, e' a se', segue lo switch, cambia lato di attacco e non si sovrappone agli altri. **Switch non gestiti e dispositivi** restano sulla linea comune che si dirama.
14. **Gateway**: quello impostato sul PC, riconosciuto dal MAC. Un solo dispositivo "Gateway" con un cavo per ogni porta (12 MAC prima e dopo). Lo switch a cui e' collegato e' la radice, solo alla prima mappa. Se c'e' un secondo apparato gemello (HA) si chiama "Gateway in stand-by". Il suo riquadro e' sempre piccolo (46): se i cavi sono tanti gli arrivano da sopra o da sotto. I suoi cavi viaggiano in fascio, vicinissimi fra loro ai due capi: si aprono solo **accanto allo switch**, dove sul cavo c'e' il nome della porta, e poi si richiudono fino al gateway.

## Pubblicare

Solo dopo aver mostrato l'esempio e ricevuto il si' dell'utente (regola 1).

1. Aumenta `VERSION` in `core.py` e "Versione" in `page.html`, poi `python build.py`.
2. `python prove/tutte.py` (circa 6 minuti, serve `pip install playwright` e Chrome installato).
3. Controlla che nel commit non ci siano dati di clienti.
4. Commit "MappaLAN X.Y: cosa cambia", push su `main`, e **subito dopo** tag `vX.Y` con release: `avvia.ps1` scarica `mappalan.py` da quel tag e ne controlla l'impronta, quindi senza tag il comando non aggiorna.
5. **L'exe va in ogni versione** (richiesta dell'utente): `python crea_exe.py`, poi `python prove/eseguibile.py`, poi si allega alla release (`gh release upload vX.Y exe/MappaLAN.exe`) con la sua impronta SHA-256 nelle note. Il README punta a `releases/latest/download/MappaLAN.exe`, quindi una release senza exe rompe il collegamento.
6. Verifica che `mappalan.py` scaricato dal tag sia identico, e anche l'exe scaricato dalla release, poi di' all'utente cosa è cambiato.

I file devono restare con fine riga LF (`.gitattributes`), altrimenti l'impronta non corrisponde. Se cambi versione di Python in `avvia.tpl`, prendi l'impronta SHA-256 del pacchetto "embeddable" dalla pagina ufficiale di python.org.

## Da sapere sul codice

- SNMP scritto a mano, v1 e v2c; della v3 si rileva solo la presenza. `version` e' un elenco parallelo a `communities` (un valore solo vale per tutte, come nei profili vecchi): e' la versione provata per prima, l'altra si prova comunque. Prova: `piu_reti`.
- Sugli HP la tabella MAC riporta il FID, non la VLAN: si converte con dot1qVlanFdbId.
- "Switch non gestito" fra due switch: attenzione ai falsi dovuti a dispositivi che si spostano. Ci sono filtri (anche per VLAN, su tutta la rete: `restless`) e una seconda lettura dopo 20 secondi (`_confirm`). Prova: `vlan_mobile`.
- Due switch possono avere un cavo per ogni rete (bridge separati sui MikroTik, VLAN su porte diverse) e vedersi su piu' porte: l'albero segue la rete di gestione, gli altri sono "secondi cavi" (`second`). Prova: `reti_separate`.
- L'HP 1820 scambia porte tagged e untagged: lo si riconosce dal PVID (`fix_vlans`). Prova: `vlan_scambiate`.
- Una porta bloccata che indica se stessa come altro capo e' quasi sempre appena collegata: si segnala solo dopo un minuto (`echo_port`). Prova: `porta_in_attesa`.
- Porta bloccata, altro capo: i MikroTik possono numerare le porte in Spanning Tree diversamente da SNMP (`own_ids`), e uno switch con Spanning Tree spento fa sembrare di avere davanti quello dopo (`beyond`). Prova: `stp_altro_capo`.
- Aggregazioni e Spanning Tree: conta lo stato dell'aggregazione, non delle sue porte (`bundled`); l'HP 1920 da' le singole porte per bloccate con se stesse come altro capo. Prova: `stp_aggregati`.
- Uno switch occupato puo' smettere di rispondere a meta' tabella: `walk` riprova con delle pause, `whole_ports` completa le colonne delle porte, `bridge_if` chiede da sola la porta che manca. Senza, sul frontale mancano porte e le aggregazioni compaiono col numero di bridge ("55") e non si aprono. Prova: `porte_mancanti`.
- Gli apparati possono mandare valori anomali: usare `nums()` per i numeri e `quad()` per gli IP.
- Cambi di porta (`portlog`, `port_change`): li rileva solo il monitoraggio; la scansione lascia lo stato vecchio alle porte cambiate e sveglia il monitoraggio, cosi' nessun cambio si perde o si ripete. Prova: `cambi_porte`.
- Percorsi dei cavi (`findRoutes`): una griglia comune a cavi grigi, gialli e blu; un punto occupato si puo' solo incrociare ad angolo retto. Mentre si trascina si rifanno solo i cavi toccati. I percorsi si riusano finche' la disposizione non cambia, ma `l` va sempre ripreso dai dati nuovi, altrimenti i cavi blu spariscono (prova: `cavi_aggiornati`). `offsets`: [x, y] dello switch, piu' [x, y] del ramo per le mappe vecchie. Prova: `connettori`.
- Fascio dei cavi del gateway (`ribbons`): un percorso solo, largo quanto il fascio, da cui si ricavano i cavi paralleli; si calcola prima degli altri, che lo possono solo incrociare. Due gateway dalla stessa parte dello switch: un fascio si apre verso l'alto e l'altro verso il basso (`lean`). Il percorso parte dallo switch, dopo il punto dove il fascio si richiude. Se non ci sta, cavi singoli come prima. Prova: `fascio_gateway`.
- Switch sistemati a mano (`keep`, `held` nella pagina, `anchor` nel programma): gli spostamenti valgono rispetto alla disposizione automatica, quindi quando si aggiunge o toglie uno switch o cambia la radice si ricalcolano, e gli altri restano fermi. Prova: `posizioni_ferme`.
- IP probabile di uno switch non gestito (`find_hidden`): solo se il MAC e' di un produttore di switch (`makes_switches`: elenchi `NETGEAR` e `MAYBE`, o prefisso di uno switch gia' riconosciuto), mai VMware e simili. Se manca una marca di switch, aggiungerla li'. Prova: `ip_probabile`.
- Gateway (`mark_gateway`, `quiet_ports`): in HA l'unita' attiva usa MAC virtuali, uno per porta, e a volte anche i fisici sulla stessa porta (sembrerebbe uno switch non gestito); quella in stand-by solo i fisici. E' stand-by un gruppo dello stesso produttore (o con il prefisso dei MAC fisici dell'attivo: l'elenco dei produttori puo' non conoscerlo), senza IP nelle stesse reti, con MAC vicini, tanti quanti quelli del gateway o i suoi fisici, e con le stesse VLAN. Dove tace si cercano porte accese e senza MAC (`quiet`) con le stesse VLAN: `guess` se il numero torna, o se fra piu' candidate una ha lo stesso numero di porta e almeno due coppie viste seguono la regola (`same`), altrimenti `maybe`. Prova: `gateway`.
- Sicurezza della pagina: chiave nel collegamento che diventa cookie, controllo di Host e dell'intestazione `X-MappaLAN`, nessun `innerHTML`.

## Stato (31 dicembre 2026)

- Pubblicata la 3.35 (gateway sempre piccolo con i nomi delle porte accanto allo switch, ricerca con alone giallo). Da confermare con una scansione vera: porte probabili dello stand-by. Da confermare su Windows vero: nuovo `avvia.ps1` (impronte, Python 3.14.10).
- Da confermare su apparati veri: lettura delle VLAN (MikroTik, Cisco; HP 1820 confermato).
- L'exe non e' firmato: firma digitale solo se l'utente la chiede.
- Idee discusse, da fare solo se richieste: suggerimento "host VMware/Hyper-V" e teaming, pulsante per le donazioni, report con logo.
