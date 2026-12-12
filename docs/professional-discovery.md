# Core Professional e Discovery

La CLI locale del Core usa Discovery 0.13 o successivo, installato
nell'ambiente Python indicato con `--discovery-python`. Il percorso
`--controller-state` identifica il profilo Discovery del controller.

I comandi `runtime-verify` e `runtime-activate` leggono il piano
revisionato da un file locale regolare e verificano il suo digest e il
catalogo d’origine. Durante l’associazione il ricevente accetta dal
ticket solo un indirizzo IP unicast in forma canonica e verifica
identità IP e certificato TLS prima di inviare il segreto di
associazione.

- `pair-start`, `pair-status` e `pair-cancel` gestiscono la sessione.
  `pair-window` mostra il QR D9 con Tk e le dipendenze facoltative in
  `agent/requirements-professional.txt`. Il codice temporaneo rimane
  nell'interfaccia durante l'attesa.
- `sync --mirror PERCORSO` mantiene un database SQLite dedicato e
  riconcilia gli eventi con lo stato corrente. Gli endpoint Discovery
  rappresentano la presenza del nodo. Le rotte di esecuzione sono
  gestite dal Core.
- `runtime-prepare` e `runtime-authorize` controllano l'hash approvato
  del manifest `_release-manifest.json` nella directory `--release-dir`. Per ripetere una richiesta dopo la perdita
  della risposta si riusa lo stesso UUID di operazione. La ricevuta
  riguarda l'autorizzazione. L'installazione richiede la procedura
  Core e il consenso del proprietario.

Prima di richiedere l'autorizzazione, il Core verifica anche ciascun file
elencato in `files` nel manifest, usando il suo `sha256`. Rifiuta percorsi
non canonici, link, reparse point e chiavi JSON duplicate. Un manifest valido
con un payload modificato non arriva alla chiamata Discovery. Il controllo
non installa né avvia il contenuto: l'installatore dovrà verificare nuovamente
la copia preparata prima della pubblicazione, usando solo i file elencati.

## Aggiungi un nodo da desktop

Nella scheda **Nodi**, **Aggiungi dispositivo** avvia la ricerca dei servizi
Vincula sulle reti IPv4 locali. **Associabili** mostra gli annunci e l’esito
della verifica del protocollo prima dell’associazione. Puoi proseguire
con il ticket di un PC compatibile o con il QR D9 del telefono.
**Altre opzioni** contiene la configurazione manuale e l’associazione
di questo PC come ricevente.

**In rete** legge le cache ARP e NDP e i lease DHCP configurati. La colonna
**Fonte** mostra l’origine di ciascun riscontro. La colonna **Riscontro**
riporta anche se un lease è attivo, scaduto o senza termine. Il nome proviene
dall’export DHCP o, per un vicino IPv4, dal DNS configurato sulla stessa rete.
Un lease descrive un’assegnazione IP. L’associazione continua a richiedere
il flusso autenticato Discovery.

Per attivare DHCP, collocare `inventory-leases.json` nel profilo locale
Discovery (`%LOCALAPPDATA%\VinculaDiscovery` su Windows e
`~/.local/state/vincula-discovery` su Ubuntu, salvo profilo esplicito).
Il profilo punta all’export autorizzato mantenuto dal router o dal server DHCP
e associa ogni file al CIDR esatto della rete. L’export viene riletto ogni
30 secondi mentre **In rete** è aperta, o subito con **Aggiorna inventario**.
La UI segnala profilo mancante, rete senza fonte corrispondente,
errori di lettura e runtime che richiedono un aggiornamento.
[Formato del profilo e dei lease](https://github.com/NOEMETRA/Vincula-Discovery/blob/main/docs/inventory-d11.md)

Il criterio di collaudo multinodo per questa funzione è vedere un dispositivo
non associato nella scheda **In rete** su Windows e Ubuntu con fonte **DHCP**.
Il comando `professional_desktop.py devices-inventory --dhcp-only` permette
di ripetere la verifica con il solo export, senza interrogare il dispositivo
o usare cache dei vicini. Il collaudo con un export sintetico su entrambi i
sistemi ha verificato la rilettura dopo aggiornamento e gli stati attivo e
scaduto senza cache o DNS. Il Samsung è comparso sul percorso ARP in entrambi
i sistemi. Per confermarlo via DHCP serve ancora un export reale. Il
WebCube di prova ha mostrato il conteggio dei dispositivi collegati senza
rendere disponibili i singoli lease nella schermata verificata.

Per associare il telefono, premi **QR per Vincula Mobile** sul PC.
Sul telefono apri **Vincula Mobile → Nodo → Collegamento → Scansiona QR
di associazione**. Il QR contiene un codice temporaneo VD9 che legge lo
scanner interno di Vincula Mobile. La fotocamera Android non lo apre
come collegamento.
Al completamento il dispositivo compare in **Associati** con la presenza
attestata dal controller. L’indirizzo mostrato è quello osservato da Discovery.
**Associati** riguarda il registro Discovery del PC che ha generato il QR.
Per consultare i computer configurati per l’esecuzione, usa **Nodi** nell’app principale.

Il pannello richiede il runtime Discovery nello stato utente standard oppure un
interprete indicato da `VINCULA_DISCOVERY_PYTHON`. Installa Tk e il supporto
QR nell’interprete selezionato. Su Ubuntu Tk è fornito da `python3-tk`. La
configurazione di un controller su una scheda locale usa il launcher del
provider e resta indipendente dall’apertura dell’app:

```text
python -m vincula_discovery service install --role controller --interface "NOME SCHEDA"
```

Il comando si esegue con l’interprete Discovery. Su Windows usa
`pythonw.exe` per installare un launcher senza console. La pagina
[Mobile](professional-mobile-package.md) descrive il runtime dei lavori
Android. Per i PC usa **Associa PC selezionato** o il ticket in **Altre opzioni**.

Dal pacchetto Core verificato, con il runtime Python preparato e un
controller Discovery attivo, apri **Nodi → Aggiungi dispositivo →
Altre opzioni → Associa un PC con ticket** nell’app Windows o Ubuntu.
Su Ubuntu la finestra usa il
lanciatore del pacchetto Debian di Vincula Core. Seleziona la rete del nuovo computer
e scegli un nuovo file di ticket su un volume che supporta permessi privati.
Il file è riservato al proprietario e la sessione dura al massimo tre minuti.
Lascia aperta la finestra e consegna il ticket al proprietario del ricevente.

Su Ubuntu, per un nuovo ricevente, il pacchetto Debian prepara il
worker e collega OpenSSH con `vincula-core provision --profile full`
e una sola elevazione locale. Il pacchetto ricarica il servizio OpenSSH
standard quando è già attivo. Il proprietario usa poi
**Nodi → Aggiungi dispositivo → Altre opzioni → Associa questo PC**.
Verifica l’identità del controller prima di premere **Associa con accesso
Full**. Su un ricevente Linux senza interfaccia grafica usa l’equivalente
[`vincula-core join`](core-debian-package.md#associa-il-ricevente-professional).

Su Windows, lo stesso percorso **Associa questo PC** apre la conferma
Full. Su un ricevente nuovo, il [comando di predisposizione Windows](local-core-setup.md#registrare-lavvio-su-un-nuovo-nodo-windows)
prepara il catalogo privato, il worker e il collegamento al file
di chiavi gestito. OpenSSH deve includere
`Vincula-Jobs/core-authorized-keys` fra i file di chiavi autorizzate
effettivi per il solo proprietario, conservando quelli già configurati.

L’app usa il catalogo selezionato e conserva nella configurazione
privata una sola identità SSH Ed25519 per UUID locale. La crea al primo
utilizzo. Per impostazione iniziale usa la configurazione Discovery del
proprietario. Un’installazione con percorsi personalizzati può fornire
`VINCULA_DISCOVERY_STATE` e `VINCULA_DISCOVERY_PYTHON` all’app una volta.
Il ricevente usa lo stesso rilascio Core approvato. Le sessioni MCP che
usano questo catalogo vedono il nodo appena è verificato e pubblicato.

Il ricevente autentica il controller con Discovery prima di aprire la
connessione HTTPS di Core. L’indirizzo IPv4 scelto deve corrispondere
a quello pubblicato da Discovery sulla rete selezionata o a quello già
configurato in un profilo Discovery gestito. Il certificato TLS di Core
viene verificato separatamente prima dell’invio del token. Se si cambia
rete, genera il ticket selezionando l’indirizzo della nuova rete.

Quando il controller accetta i dati del ricevente installato, Core usa
il launcher Discovery dello stesso profilo per pubblicare la presenza.
Su Linux è un’unità systemd utente. Su Windows è un’attività pianificata
al login, avviata con `pythonw.exe`. Se il launcher sta già pubblicando,
Core lo riusa. L’interfaccia riporta separatamente l’invio al controller
e lo stato della presenza. Se il gestore dei servizi rifiuta l’avvio,
il ricevente conferma comunque l’offerta già accettata e indica la
presenza come indisponibile.

Lo stesso ricevente può associarsi a più controller. Per un ticket
ricevuto dall’azione **Associa questo PC**, Core crea un profilo Discovery
privato per l’UUID del controller. Ogni associazione confermata dal
proprietario aggiunge la chiave pubblica di quella origine allo stesso
worker e rende disponibile lo stesso UUID Core nel catalogo dell’origine.
I due controller possono revocare le rispettive associazioni in modo
indipendente. Un percorso indicato esplicitamente con `--discovery-state`
e un’identità Discovery fissata nell’intento di installazione continuano
a usare il profilo selezionato.

Per confermare più origini insieme, apri una sessione su ciascun controller
e riunisci i ticket ancora validi in un file privato.

```sh
vincula-core professional pack-tickets --output gruppo.json controller-a.json controller-b.json
```

Il pacchetto Windows espone lo stesso comando tramite
`python -I -B agent/professional_desktop.py pack-tickets`. Seleziona
`gruppo.json` da **Associa questo PC** e verifica gli indirizzi e gli UUID
mostrati prima di confermare una volta l’accesso Full. Da un ricevente
Linux headless puoi presentare il file già approvato a
`vincula-core join < gruppo.json`. Core invia un’offerta separata a ogni
origine, poi avvia la pubblicazione della presenza. In caso di esito
parziale, il risultato riporta quanti controller hanno ricevuto l’offerta.
Il file di gruppo contiene i codici temporanei degli originali e richiede
lo stesso trattamento riservato.

### Raccolta dei ticket dalle origini autorizzate

Nella finestra **Associa un nodo Professional** di Ubuntu e Windows,
il proprietario usa **Autorizza raccolta dei ticket** per scegliere la
rete e le origini abilitate. Può cambiare o svuotare la selezione in
seguito. Dall’origine abilitata, **Gruppo di controller** mostra i
controller selezionabili nel catalogo Core. Seleziona i membri e premi
**Crea ticket**. La finestra resta aperta mentre il proprietario del
nuovo computer verifica il ticket di gruppo e conferma l’accesso Full.

Ogni proprietario può abilitare sul proprio controller la raccolta da
un UUID Core già associato. Questa configurazione si fa una volta per
origine, con l’indirizzo locale raggiungibile dal nuovo ricevente.

```sh
vincula-core professional configure-ticket-provider --initiator UUID_ORIGINE --bind IP_LOCALE
```

Dall’origine abilitata, la raccolta apre le sessioni sui due controller
selezionati e crea direttamente il ticket di gruppo.

```sh
vincula-core professional collect-tickets --controller UUID_A --controller UUID_B --ticket-output gruppo.json
```

Il pacchetto Windows espone gli stessi comandi attraverso
`python -I -B agent/professional_desktop.py`. I controller devono avere
una rotta Core già associata con l’origine e un profilo Discovery
funzionante. Ogni richiesta verifica lo stato Core, la chiave SSH
associata e la configurazione del proprietario. Il ricevente conferma
gli UUID del gruppo una sola volta attraverso **Associa questo PC**.
Le sessioni restano aperte fino agli esiti e il file temporaneo viene
rimosso alla chiusura. I codici vengono trasmessi sul canale SSH e nel
file privato. Gli aggiornamenti di stato riportano solamente conteggio,
scadenza e identificativi.

### Persistenza dell’associazione

Per un nuovo profilo Windows, Core assegna i permessi al SID dell’account.
Il launcher può quindi usare i dati dell’associazione anche quando
l’installazione avviene con un token elevato e l’attività gira con
privilegi ordinari.

Chiudere la finestra durante l’attesa rende inutilizzabile il ticket locale.
Prima di confermare la ricezione dei dati, il controller salva il piano
di configurazione nel profilo privato del catalogo. Dopo la ricezione
rimuove il ticket e prosegue con la verifica SSH.

Se il processo si chiude durante la verifica, il server MCP riprende
l’associazione mentre è in esecuzione o al successivo avvio con lo stesso
catalogo. L’UUID di operazione, il nodo, l’impronta SSH e lo stato Core
restano quelli confermati. Core conserva il passaggio Discovery prima
di consumarlo e riutilizza lo stesso passaggio finché è valido. Se nel
frattempo viene aggiunto un altro nodo, Core aggiorna la sola revisione
attesa del catalogo. Il recupero richiede la presenza Discovery aggiornata
e verifica il worker prima di pubblicare il nodo. Una revoca interrompe
il recupero. I due profili Ask e Full restano selezionabili nei flussi
generici di configurazione.

### Collaudo del recupero

Nel collaudo Ubuntu del 4 dicembre 2026, il pacchetto del commit
`789b28c` ha usato Discovery e OpenSSH su loopback con profili temporanei.
Il processo di associazione è stato terminato subito dopo il consumo del
passaggio Discovery. Una sessione MCP già aperta ha recuperato l’UUID
originale, pubblicato il nodo e avviato un lavoro Full con il codice di
uscita atteso, 7. Il registro Discovery conteneva un solo evento di
consumo e il catalogo conservava un altro nodo aggiunto fra i tentativi.

La prova copre il recupero a partire dall’offerta già salvata. Prima
della ricezione dell’offerta, la chiusura del listener interrompe il
ticket in corso. La prova usa un ricevente Linux temporaneo. Il collaudo
sulle installazioni fisiche e l’avvio della presenza Windows prima del
login rimangono da eseguire.

### Ricevente pulito su Kali

Su Kali, OpenSSH 10.6p2 restituisce `AuthorizedKeysFile` nella
configurazione effettiva. Il provisioning riconosce il nome della
direttiva anche in questa forma e conserva il valore esatto dei
percorsi, comprese maiuscole e spazi.

Il pacchetto di `0c2f6e6` è stato verificato sul PC Kali con Discovery
0.13.0 e OpenSSH in loopback in un ambiente temporaneo. Il ricevente
ha consumato il ticket e avviato il worker. Una sessione MCP già aperta
ha rilevato il quarto nodo, che ha concluso un lavoro Full con il
codice di uscita atteso, 7. La chiave e la sessione SSH preesistenti
nella prova sono rimaste operative. L'installazione in uso sul PC
è rimasta separata dal collaudo.

### Collaudo dopo l’aggiornamento del ricevente

Il 4 dicembre 2026 la prova Ubuntu in loopback ha associato un ricevente
preparato con Core `8b376f5` e aggiornato a `16f7dda`. Discovery 0.13.0
proveniva dalla revisione `077db32c900fe751f9d9858b726808a6c3f8bc0c`.
La prova ha usato OpenSSH, due worker Core reali in sequenza e un profilo
temporaneo. La pubblicazione degli helper aggiornati è stata simulata
nel profilo di prova.

Il ricevente ha rifiutato il nuovo pacchetto prima della pubblicazione
degli helper e di nuovo mentre il worker precedente era ancora attivo.
Dopo l’avvio del successore, la sessione MCP già aperta è passata da tre
a quattro nodi e ha eseguito un programma Full con codice di uscita 7.
L’UUID del nodo, lo stato Core, il file del catalogo, il database e
l’intento di installazione sono rimasti gli stessi. La chiave SSH
preesistente ha continuato a funzionare.

Il gestore dei servizi era deliberatamente indisponibile nel profilo di
prova. Il ricevente ha restituito `offer_submitted` con
`discovery_presence: unavailable`, e il controller ha confermato il
nodo come attivo. L’avvio della presenza dopo un riavvio e la prova
sulle installazioni fisiche restano da verificare.

### Collaudo da due origini

Il 4 dicembre 2026 la prova Ubuntu in loopback ha usato Core `b93fb25`,
Discovery 0.13.0 e OpenSSH. Due controller avevano cataloghi, UUID,
profili Discovery e chiavi SSH distinti. Entrambe le sessioni MCP erano
già aperte. Dopo la propria associazione, ciascuna ha visto lo stesso
quarto nodo con lo stesso UUID Core, database e generazione del worker.
La seconda origine ha letto il log e il codice di uscita 7 del lavoro
avviato dalla prima.

La revoca della prima associazione ha rimosso la sua chiave dal
ricevente. La seconda origine ha eseguito un nuovo lavoro Full con
codice di uscita 7 e l’accesso SSH preesistente è rimasto disponibile.
La prova ha usato un profilo temporaneo con avvio della presenza
persistente disabilitato. Ogni ticket ha avuto la propria conferma del
proprietario. La pubblicazione automatica a un gruppo di origini già
autorizzate e il collaudo sui PC fisici restano da completare.

Il collaudo successivo con Core `e772f7b` ha preparato due sessioni
Discovery attive, creato il ticket di gruppo e verificato le identità
mostrate dall’anteprima. Una sola consegna del file al ricevente ha
pubblicato lo stesso quarto nodo in entrambe le sessioni MCP già aperte.
La seconda origine ha letto il risultato del primo lavoro e ha eseguito
ancora dopo la revoca della prima. In una seconda prova il ticket includeva
anche un controller indisponibile. Il ricevente ha confermato due
offerte su tre e ha segnalato il terzo esito come da verificare.

Le due prove hanno usato Discovery 0.13.0 e OpenSSH in loopback.

Con Core `5796587`, un terzo controller abilitato ha raccolto i due
ticket tramite le rispettive connessioni Core SSH con chiavi verificate.
Una sola consegna del file al ricevente ha reso disponibile il quarto
nodo su entrambe le sessioni MCP già aperte. Il secondo controller ha
letto il codice di uscita 7 del lavoro avviato dal primo. Dopo la revoca
del primo collegamento, il secondo controller ha eseguito un altro lavoro
e conservato la propria chiave. Il processo di raccolta ha mostrato
conteggi e identificativi e ha rimosso il file temporaneo alla chiusura.
La prova ha usato profili Linux isolati in loopback.

Con Core `96f4c61`, la finestra GTK ha avviato la stessa raccolta dalle
due origini selezionate. Il nuovo nodo è comparso nelle due sessioni
MCP già aperte e il lavoro è rimasto leggibile da entrambe. In una prova
separata, **Annulla** ha chiuso le due sessioni Discovery ancora in
attesa e rimosso il ticket privato. Il ricevente ha conservato il worker
e le proprie autorizzazioni e i cataloghi sono rimasti a tre nodi.
Le prove hanno usato un display GTK isolato, Discovery 0.13.0 e OpenSSH
su loopback.

Il sorgente WinForms di `b46a8c8` ha compilato sul Lenovo in una
sessione OpenSSH di sistema. Il compilatore ha prodotto `Linux Dock.exe`
da 165 376 byte in una directory temporanea, poi rimossa. Il pacchetto
Debian Core dello stesso commit contiene il lanciatore con i comandi
di delega e raccolta. Il collaudo operativo sui PC fisici resta da
completare.

### Sessioni MCP sui PC fisici

Il 4 dicembre 2026 tre nuove sessioni SDK hanno usato il Core candidato
`6514d19` e i profili MCP dei tre computer. Il client ha verificato il
manifest e i digest di tutti i file del pacchetto. Ogni sessione ha
usato una copia temporanea del proprio catalogo, con la riconciliazione
delle associazioni disabilitata per la prova. I profili e i cataloghi
originali erano identici prima e dopo la lettura. Sul Lenovo il client
è stato avviato da OpenSSH nella sessione di sistema 0.

| Origine | Ubuntu | Windows | Kali | Lettura del lavoro Ubuntu |
| --- | --- | --- | --- | --- |
| Ubuntu | Raggiungibile, heartbeat fresco | Irraggiungibile | Raggiungibile, heartbeat fresco | Codice di uscita 7 e marker verificati |
| Windows | Irraggiungibile | Raggiungibile, heartbeat scaduto | Raggiungibile, heartbeat fresco | Irraggiungibile |
| Kali | Raggiungibile, heartbeat fresco | Raggiungibile, heartbeat scaduto | Raggiungibile, heartbeat fresco | Codice di uscita 7 e marker verificati |

Tutte le sessioni hanno esposto 46 strumenti e i tre nodi registrati.
Laddove erano raggiungibili, gli UUID del nodo e dello stato Core
coincidevano tra le origini. Sul Lenovo la scheda Ethernet risultava
scollegata e l’indirizzo della rete diretta era assente. Il task del
worker era `Interactive` in stato `Ready`. Kali ha raggiunto Windows
via Wi-Fi e ha letto le sue risorse, con l’ultimo heartbeat scaduto.
La disponibilità per una nuova esecuzione su Windows resta da verificare.

Ubuntu ha dichiarato il PTY disponibile sia localmente sia da Kali.
Kali, interrogato localmente, e Windows, interrogato da Kali, hanno
risposto che il terminale interattivo era indisponibile. La rotta
Ubuntu → Kali ha restituito un errore di versione del protocollo alla
richiesta di supporto terminale.

In una prova successiva, Kali ha aperto un PTY sul worker Ubuntu,
chiuso il client MCP e ricollegato un secondo client allo stesso UUID
`f906b482-db4f-4f13-a43f-8568387145c9`. Il programma ha ricevuto
l’input dopo il ridimensionamento a 19 righe per 71 colonne. Il
secondo client ha letto i nuovi byte a partire dall’offset conservato
e il codice di uscita 7. Una sessione MCP avviata direttamente su
Ubuntu ha letto lo stesso risultato dalla cronologia del worker.

Il candidato è stato collaudato sui worker già installati.
L’attivazione del pacchetto sui tre PC e il collaudo live di una nuova
associazione desktop sono fasi distinte. La matrice funzionale Windows
e Ubuntu con Python 3.10 e 3.14 è passata sul codice di `b46a8c8`.
[Esecuzione CI](https://github.com/Daniele-Cangi/Vincula/actions/runs/47422312855)

### Verifica del desktop

Dopo un’associazione riuscita, **Aggiungi al gruppo di schermi** apre il
layout con il nuovo nodo già selezionato in una cella libera adiacente.
Per un nodo già registrato, selezionalo in **Nodi** e usa **Configura
gruppo con questo nodo**. Se il gruppo ha già un layout, conserva il PC
principale, le posizioni degli altri schermi e l’impostazione degli
appunti. Modifica la disposizione e premi **Salva layout** prima di
usare **Avvia gruppo**.

Su Windows e Ubuntu, **Rileva e riconnetti nodi** verifica gli indirizzi
dei nodi già registrati. **Avvia gruppo** esegue lo stesso controllo sui
membri del layout prima di avviare Deskflow. Per un nodo associato a
Discovery, Vincula usa il suo annuncio. Per una rotta SSH registrata
prima dell'associazione, prova nell'ordine gli annunci compatibili, la
cache dei vicini e la ricerca attiva sulle reti abilitate. Aggiorna
l'indirizzo soltanto dopo aver verificato la chiave host e l'accesso SSH
già registrati.

Il server MCP verifica in background le rotte Wi-Fi IPv4 salvate senza
un indirizzo sorgente esplicito, usando annunci e vicini. La ricerca
attiva parte dalla GUI. Il cambio di indirizzo mantiene lo stesso UUID
e la stessa associazione.

Il candidato è stato collaudato sui tre PC. Da Windows e Ubuntu,
il comando della GUI ha recuperato Kali usando copie del catalogo
con un indirizzo obsoleto. Una sessione MCP su Kali ha recuperato
entrambe le rotte da un'altra copia del catalogo e ha ottenuto risorse
aggiornate da Ubuntu e Lenovo. I cataloghi in uso e le chiavi host
registrate sono rimasti intatti. I cambi di indirizzo sono stati
simulati nelle copie sulla rete attuale. Restano il cambio di rete
fisico e la ripartenza di mouse, tastiera e appunti.

Con il commit `4ef2a11`, il collaudo GTK ha usato il risultato di una
vera associazione Discovery 0.13.0 e OpenSSH in loopback. Il nodo
era già disponibile via MCP e aveva eseguito un lavoro Full. La
finestra ha selezionato quello stesso UUID nel layout; il catalogo è
passato da tre a quattro schermi dopo **Salva layout**. La prova
ha usato un display GTK isolato e si è fermata al salvataggio.

Il [collaudo Deskflow su quattro schermi X11](../tools/check_desktop_x11_group.py)
usa Xvfb, xauth, xev, xset, xdpyinfo, xdotool, xclip e un motore Linux
già approvato. Crea quattro display e certificati temporanei. I tre
client gestiti verificano il principale di prova. Il test misura
passaggio del puntatore, tastiera, click, rotella e appunti fra
principale, quarto schermo e un altro client. Si può ripetere con
un periodo di osservazione fra due sequenze di input:

```sh
python3 -I -B tools/check_desktop_x11_group.py \
  --artifact /percorso/al/motore-approvato \
  --manifest-sha256 SHA256_DEL_MANIFEST --hold-seconds 660
```

Il principale di laboratorio usa il motore X11 con TLS. Il gruppo
gestito del prodotto usa Windows come principale. La prova su
quattro display integra quella del layout GTK. Il collaudo con un
quarto PC fisico, il principale Windows e il consenso Wayland
richiede le rispettive sessioni grafiche.

Il motore con manifest `da6596758585aa286b67d9ce63a8b55e540341886bb1478b7892135f201a5dcc`
ha mantenuto i tre client pronti per 660,24 secondi. Poi ha superato
un nuovo scambio di input e appunti e tutti e tre i client hanno
confermato l’arresto.

Dopo l’associazione, seleziona il computer nel catalogo e apri
**Verifica nodo**. Il campo **Desktop** indica se il componente è da
installare, se la verifica richiede un aggiornamento di Core o se il
runtime installato e il suo supervisore rispondono. Il controllo usa la
rotta Core già associata con l’impronta SSH e lo stato del destinatario
attesi. Un nodo con un gruppo già attivo può risultare indisponibile
per questa verifica.

Il controllo legge la configurazione e verifica il supervisore.
L’anteprima del layout rimanda a **Verifica nodo** per i computer
associati tramite Core. Il consenso della sessione grafica viene
richiesto all’avvio del gruppo quando previsto dal sistema operativo.

Il collaudo Ubuntu del 4 dicembre 2026 ha usato il pacchetto del commit
`6590887`, Discovery e OpenSSH su loopback. Sullo stesso nodo appena
associato, la verifica ha restituito in sequenza componente assente,
supervisore indisponibile e runtime verificato dopo l’avvio del supervisore
reale. L’endpoint del supervisore è rimasto invariato. Il motore era un
artefatto sintetico con manifest verificato. Il collaudo non ha avviato
una sessione di condivisione.

### Controllo del gruppo sulle rotte associate

Il coordinatore usa la rotta SSH autenticata anche per preparare e
controllare il desktop di un nodo Professional. Il proprietario deve
installare e abilitare il componente desktop. Il ricevente usa il
catalogo desktop già configurato oppure il catalogo Core associato
quando la selezione desktop è ancora assente.

Se il coordinatore autenticato è anche il PC principale, il ricevente
può accettare il layout anche quando conosce solo il proprio UUID. Il
layout viene salvato nel profilo di quella sessione. Per raggiungere il
principale usa la rotta desktop già configurata, se disponibile. Su
un collegamento SSH diretto può altrimenti usare l’indirizzo sorgente
riportato da OpenSSH nella sessione autenticata. Con un coordinatore
diverso dal principale, il ricevente usa i membri e la rotta già
registrati nel suo catalogo. Il traffico di mouse, tastiera e appunti
usa Deskflow con verifica reciproca dei certificati TLS. [OpenSSH](https://man.openbsd.org/ssh#SSH_CONNECTION)

Il canale di controllo verifica lo stato Core e la chiave associata.
Per l’avvio accetta soltanto il comando Deskflow preparato localmente
per lo stesso gruppo, revisione e autorizzazione. Il canale resta aperto
durante la sessione. Lo stop e la lettura del suo esito usano canali
separati vincolati all’istanza del supervisore e all’UUID della sessione.

Sul ricevente Windows, l’attivazione del Core aggiorna automaticamente
i launcher SSH gestiti che riconosce dopo la conferma del worker. La
procedura riusa le chiavi pubbliche, gli UUID Core e le associazioni già
registrate. Il launcher aggiornato inoltra le richieste Core ai worker
precedenti anche dopo un ripristino. Il risultato dell’attivazione
indica quante voci sono state aggiornate o conservate. Se il controllo
rimane in attesa, una nuova esecuzione dell’attivazione riprende la
verifica dei launcher.

Il collaudo Ubuntu del 4 dicembre 2026 ha usato il pacchetto del commit
`aef22c6` con Discovery, OpenSSH e il supervisore desktop reale in loopback.
Il canale ha verificato il nodo, avviato un componente di prova vincolato
alla sessione e mantenuto la sessione con heartbeat. Il ricevente ha
rifiutato un comando diverso. Con il catalogo desktop temporaneamente
indisponibile, il canale di stop ha arrestato il componente e confermato
lo stato finale. Il collaudo ha usato un componente sintetico e si è
fermato al controllo della sessione.

Il collaudo Ubuntu del 4 dicembre 2026 ha usato il pacchetto del commit
`fd8c567`, OpenSSH e il binario Deskflow gestito con manifest verificato.
Il ricevente aveva un solo UUID nel catalogo Core, il proprio. Ha
generato l’identità TLS di sessione, configurato il client con l’indirizzo
sorgente SSH, preparato il gruppo e completato lo stop sul supervisore.
Il catalogo Core è rimasto identico e il ricevente ha continuato a usare
quel catalogo anche per il desktop. La prova in loopback copre il
provisioning e il controllo del client. Lo scambio di input e appunti
richiede il collaudo con il principale Windows e i client reali.

### Revoca dall’origine Core

Per una nuova associazione Professional, il Core registra la coppia di UUID
del controller e del nodo Discovery insieme alla rotta Core verificata.
Prima di usare quella rotta, legge l’autorizzazione dal profilo Discovery
scelto durante l’associazione. La presenza offline è compatibile con un
collegamento SSH attivo. Una revoca, un’identità diversa o un profilo illeggibile
impediscono le nuove richieste su quella rotta anche in una sessione MCP
già aperta con questa versione. Il catalogo conserva il nodo e il suo UUID.

Dal controller, l’operatore può ritirare la chiave di una nuova associazione
Professional con un’unica operazione. Usa l’UUID Core mostrato in **Nodi**.

```sh
vincula-core professional revoke --node UUID_CORE
```

Il pacchetto desktop Windows espone lo stesso comando con
`python -I -B agent/professional_desktop.py revoke --node UUID_CORE` nella
directory del Core. Vincula registra la revoca in Discovery e usa la rotta
SSH fissata per inviare un comando dedicato. Il ricevente confronta il
nodo, lo stato Core e la chiave autenticata. La ricevuta `key_withdrawn`
conferma la rimozione di quella sola chiave. I programmi già avviati
continuano secondo la policy del worker.

Se il ricevente è offline o manca la ricevuta, Vincula restituisce
`withdrawal_unconfirmed` e conserva il tentativo nel profilo del controller.
Un server MCP aggiornato riprova mentre è in esecuzione e riprende i
tentativi al successivo avvio con lo stesso catalogo. Applica anche le
revoche registrate direttamente in Discovery. La verifica avviene ogni
30 secondi e trascorre almeno un minuto tra i tentativi automatici
sulla stessa associazione. Il blocco delle richieste
Core resta in vigore durante l’attesa. La ricevuta del ricevente viene
conservata, così una seconda richiesta restituisce lo stesso esito.
Un collegamento SSH fallito da solo lascia l’esito da confermare.
Le rotte manuali e le chiavi create prima del vincolo al singolo controller
mantengono il proprio flusso di revoca locale.

### Installazione da main e riavvio del quarto nodo virtuale

Il 12 dicembre 2026 il pacchetto Core di `a5f2090` è stato installato
su una VM Ubuntu 24.04 pulita con Discovery 0.13.0. Il provisioning
ha avviato il worker Full e aggiornato il file di chiavi gestito di
OpenSSH. Una seconda esecuzione ha conservato l’identificativo
dell’operazione, lo stato Core e la generazione del worker. La chiave
SSH preesistente è rimasta disponibile.

Due controller con cataloghi e identità distinti avevano tre nodi
ciascuno e una sessione MCP già aperta. Una sola consegna del ticket
di gruppo ha reso disponibile lo stesso quarto nodo in entrambe le
sessioni. Il primo controller ha avviato un programma nativo e il
secondo ha verificato l’output atteso e il codice di uscita `7`.

Dopo il riavvio della sola VM, l’unità di sistema è ripartita senza
login grafico. La generazione del worker è cambiata e lo stato Core
è rimasto lo stesso. Il lavoro precedente ha conservato l’output e
il codice `7`, riletti dopo il riavvio tramite il Core del ricevente.

Le due sessioni della prova usavano OpenSSH su loopback nella VM. Restano
da verificare sul rilascio corrente il cambio d’indirizzo su due reti
reali e l’associazione di un quarto PC fisico dalle GUI installate.

### Ripristino della connessione dopo un cambio di indirizzo

Per un nodo Professional già associato, il server MCP controlla la
presenza Discovery durante la riconciliazione periodica. Se l’indirizzo
osservato è diverso e la rotta SSH corrente è ancora raggiungibile, Core
continua a usare la rotta corrente. In caso di errore di trasporto, prova
il nuovo indirizzo con l’account, la porta, l’identità e il pin SSH già
configurati. La prova chiede soltanto le informazioni del nodo e verifica
gli UUID del nodo e del suo database Core.

Il nodo deve continuare a pubblicare la propria presenza. Il launcher
di Discovery segue le condizioni di avvio della piattaforma. Su Linux
l’avvio prima del login va verificato con la configurazione systemd
dell’account. Su Windows l’attività utente richiede il login.

Prima di salvare il solo host, Core ricontrolla l’associazione Discovery,
la scadenza dell’osservazione, la voce nel catalogo e il pin locale. Un
indirizzo dietro NAT può fallire la prova. Un nodo revocato, una chiave
host diversa o uno stato Core sostituito lasciano la rotta precedente
invariata. Le sessioni MCP dello stesso catalogo usano la rotta aggiornata
alla chiamata successiva e possono rileggere i lavori tramite gli UUID
originali. Il recupero della rotta non ripete le operazioni che avevano
perso la risposta. [Contratto Discovery Professional](https://github.com/NOEMETRA/Vincula-Discovery/blob/077db32c900fe751f9d9858b726808a6c3f8bc0c/docs/professional-core-contract-v1.md)

Nel collaudo Ubuntu con Core `8e5941d` e Discovery 0.13.0, la stessa
sessione MCP ha aggiunto il quarto nodo virtuale e ha rifiutato il nuovo
indirizzo quando OpenSSH presentava una chiave diversa. Con la chiave
host verificata, ha rilevato il cambio in 17,4 secondi, ha letto il
risultato originale e ha eseguito un nuovo lavoro Full. Il catalogo ha
aggiornato il solo indirizzo del nodo.

### Predisposizione OpenSSH su Windows

Da una PowerShell amministrativa, usa il pacchetto Core verificato in una
directory controllata dagli amministratori, con Python installato per il
sistema e `pywin32` disponibile. Il nome è l’account locale del worker.

```powershell
python.exe -I -B .\agent\windows_openssh_install.py plan --owner nomeutente
python.exe -I -B .\agent\windows_openssh_install.py install --owner nomeutente
```

`plan` è facoltativo e verifica il risultato con il parser di Win32
OpenSSH. `install` ripete i controlli, aggiunge il file gestito per
quell’utente e conserva il backup e i permessi della configurazione.
Gestisce anche la regola per gli amministratori quando l’estensione è
compatibile con le regole esistenti. Il servizio OpenSSH di Windows legge
il file aggiornato al successivo avvio. [Configurazione OpenSSH per Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh-server-configuration#authorizedkeysfile)

## Collaudo isolato

Dalla radice del Core, usando il Python in cui Discovery è installato:

```text
python -m unittest discover -s agent -p test_professional.py
python tools/check_professional_discovery.py --discovery-python PERCORSO_PYTHON
python tools/check_professional_discovery.py --native-presence --discovery-python PERCORSO_PYTHON
```

La prova avvia un controller effimero su loopback, rifiuta un indirizzo
assente dall’annuncio DNS-SD e associa il profilo all’indirizzo
autenticato. Una seconda richiesta verifica di nuovo l’identità e riusa
lo stesso profilo. La prova aggiorna poi l’indirizzo del nodo mantenendo
lo stesso UUID, ripete un consumo di provisioning e verifica che la revoca sia visibile nel mirror
e impedisca di usare la stessa rotta Core. Usa un
manifesto sintetico, un catalogo sentinella e file di stato
temporanei. Il test copre l'autorizzazione del runtime. L'installazione
del servizio, la scansione del QR con Mobile e la prova su rete fisica
appartengono alle fasi di collaudo successive.

La variante `--native-presence` crea un launcher temporaneo nel gestore
servizi dell’utente. Verifica una pubblicazione successiva alla prima e
rimuove il launcher alla fine. Con Discovery 0.13.0 e un controller
su loopback, la prova ha osservato il rinnovo sia dall’unità systemd
utente su Ubuntu sia dall’attività pianificata sul Lenovo. Sul Lenovo
la prova ha usato il profilo nuovo con il SID dell’account e il
launcher `pythonw.exe`.

Con Discovery 0.13.0 e OpenSSH su loopback, il rilascio `dbf533c`
ha recuperato il nodo da `127.0.0.1` a `127.0.0.2` in 19,23 secondi
dall’avvio del listener con la chiave host originale. Prima, sul nuovo
indirizzo, il listener con una chiave diversa è stato respinto. Durante
la prova il ricevente ha continuato a pubblicare la presenza attraverso
il comando Discovery `register`. La stessa sessione MCP ha riletto
il lavoro originale con codice 7 e avviato un altro lavoro Full.
La sola modifica al catalogo era l’host SSH. UUID di stato, generazione
del worker, pin e file delle autorizzazioni erano gli stessi.
Le prove automatiche mirate si eseguono con
`python -m unittest discover -s agent -p 'test_professional_revocation.py'`.

Su Windows, `python -m unittest discover -s agent -p test_windows_receiver.py`
verifica il comando forzato e il trasporto binario attraverso il prompt
nativo. Sul Lenovo, un listener temporaneo OpenSSH 9.5p2 su loopback ha
accettato sia la chiave preesistente del collaudo sia quella Core. La chiave
Core ha inoltrato il frame a un processo di prova e ha rifiutato un comando
fuori protocollo. Il collaudo tra lo ZIP desktop e Debian usa un worker Core
reale sul ricevente Linux isolato.

`python -m unittest discover -s agent -p test_windows_openssh_install.py`
usa sul Lenovo il parser OpenSSH nativo e copie temporanee della
configurazione per verificare backup, ACL, ripetibilità e recupero dopo
una modifica concorrente. Un listener temporaneo ha mantenuto accessibile
la chiave precedente mentre l’installer aggiornava il file su disco. Dopo
il riavvio del solo listener di prova, la chiave nuova ha eseguito il
comando vincolato e la chiave precedente ha mantenuto il suo accesso.

## Ricerca attiva nella scheda In rete

Una versione aggiornata di Discovery aggiunge **Cerca via ARP**. Scegli
la scheda locale e la rete dal menu di **In rete**. Una risposta compare
con fonte **ARP attivo** anche quando il dispositivo non ha Vincula.
Eventuali nomi provengono dal DNS locale. Un dispositivo senza nome
rimane visibile come **Dispositivo sconosciuto**.

**Ricerca automatica** memorizza la scelta per il profilo di rete riconosciuto
dal sistema e per il CIDR. Quando **In rete** è aperto, Vincula ripete la
ricerca a intervalli di almeno 90 secondi. Puoi togliere la spunta dalla rete
selezionata. Per i profili non identificati rimane disponibile la ricerca
manuale sulla scheda selezionata. Il rilevamento è limitato alle reti locali
da /24 a /31. Su Ubuntu la ricerca attiva può usare il programma di sistema
`iputils-arping`, se installato. In assenza di accesso ARP rimangono
disponibili cache, DNS e feed configurati.
