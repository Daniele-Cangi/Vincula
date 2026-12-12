# Collaudo del primo protocollo per file grandi

## Ripresa da un altro PC con i profili MCP installati

Il 12 dicembre un client MCP su ASUS TUF ha creato un trasferimento
Lenovo → Kali di **67.109.121 byte**, con autorità su ASUS TUF e profili
`full` già abilitati per il collaudo. Ha inviato due blocchi da 4 MiB e
chiuso la sessione MCP. Per ripetere la prova, usare un file sintetico in
una cartella di test già autorizzata, avviare con `start_large_transfer`
e avanzare con `max_blocks=2` fino a due blocchi verificati. Dalla nuova
origine, usare lo stesso UUID e la stessa autorità in `get_large_transfer`
e nelle chiamate successive. Il primo avanzamento dalla nuova origine
deve verificare due blocchi e riportare zero byte copiati.

Il profilo installato del Lenovo ha ritrovato il trasferimento, ma OpenSSH
è andato in timeout durante la lettura binaria dello stato di Kali. Il
client MCP su Kali ha quindi ripreso lo stesso manifest e gli stessi
endpoint. Ha ricontrollato gli 8 MiB iniziali senza ritrasmetterli, ha
copiato i 58.720.513 byte rimanenti e ha atteso la pubblicazione. Il file
ha restituito lo SHA-256
`a41e1c184d9274baebd16cff88130a137c608ae2973578b6bdb036bb6f8e6d86`.
Dopo `cleanup_large_transfer`, le prenotazioni erano a zero e l'hash del
file finale era ancora lo stesso. Il collaudo ha poi rimosso le proprie
cartelle sintetiche.

Il confronto sul Lenovo ha isolato il tipo di file passato come stdin a
OpenSSH. Due prove con il file temporaneo anonimo hanno superato il limite
di osservazione di dieci secondi. Quattro prove con un file nominato nello
stesso spool hanno ricevuto la risposta binaria in meno di un secondo.
Il client Windows usa ora un file nominato, riaperto in sola lettura
dentro una directory temporanea rimossa alla fine di ogni scambio.
Dimensione del frame, timeout, chiavi SSH e autorizzazioni restano quelli
del protocollo esistente.

Il candidato Windows ha recuperato il secondo trasferimento dallo stesso
checkpoint e ha verificato entrambi i blocchi, con zero byte ritrasmessi.
L'avanzamento si è fermato alla prima scrittura di un blocco da 4 MiB.
Il trace dello scambio binario indica timeout a 30 secondi e il destinatario
ha conservato il checkpoint. Il riscontro sul socket Kali ha mostrato
104.397 byte ricevuti, inclusi i dati del protocollo SSH, senza ulteriore
progresso durante la finestra osservata. La correzione qualifica quindi
lettura e verifica dal Lenovo. Il completamento della copia con il Lenovo
come coordinatore resta da qualificare.

Il Lenovo usa OpenSSH for Windows 9.5p2. Un secondo tentativo con timeout
diagnostico di 70 secondi, limitato alla sessione isolata, ha riprodotto il
blocco della scrittura. Le 23 prove di framing e trasporto passano su
Ubuntu e sul Lenovo. Il candidato non è stato attivato nel profilo MCP
abituale del Lenovo. Kali ha concluso anche il secondo trasferimento,
con lo stesso SHA-256 atteso. I due collaudi hanno concluso il cleanup
con zero byte prenotati e rimosso le proprie cartelle sintetiche.

### Input asincrono per OpenSSH su Windows

Un ricevitore Python via SSH ha riprodotto il blocco fuori da Vincula.
Sul Lenovo, OpenSSH 9.5p2 e la versione portatile 10.4p1 Preview hanno
consegnato un input da 32 KiB e si sono fermati esattamente a 102.400 byte
per gli input da 256 KiB e 4 MiB verso Kali. OpenSSH 9.5p2 ha riprodotto
il limite anche verso Ubuntu tramite Ethernet. Un test TCP diretto
Lenovo → Kali ha consegnato gli stessi 4 MiB con SHA-256 verificato.
La versione portatile, verificata con digest e firma Microsoft, è stata
usata in una cartella temporanea. [Release Win32-OpenSSH](https://github.com/PowerShell/Win32-OpenSSH/releases/tag/10.4.0.0p1-Preview)

OpenSSH per Windows usa `ReadFileEx` e un buffer di ingresso da 100 KiB.
Con un handle aperto con `FILE_FLAG_OVERLAPPED`, lo stesso client di
sistema ha consegnato e verificato tutti i 4 MiB sia su Kali sia su
Ubuntu. Vincula apre ora il file di input in questa modalità su Windows,
sempre in sola lettura. Il codice di framing, l'identità dei peer e le
regole di accesso del protocollo restano invariati. [Implementazione Win32-OpenSSH](https://github.com/PowerShell/openssh-portable/blob/latestw_all/contrib/win32/win32compat/fileio.c)

Il candidato Windows isolato ha poi completato un nuovo trasferimento
Lenovo → Kali di 67.109.121 byte avviato da ASUS TUF. Dopo la chiusura
della sessione Ubuntu, il Lenovo ha rilevato gli stessi UUID, verificato
i due blocchi iniziali senza ritrasmetterli e consegnato i restanti
58.720.513 byte. La fase di ripresa e pubblicazione ha richiesto 75,427
secondi in questa singola prova. Kali ha verificato lo SHA-256 prima e
dopo il cleanup. Entrambe le prenotazioni erano a zero e le cartelle
sintetiche sono state rimosse. La suite di framing e trasporto passa
24 test su Windows e 23 su Ubuntu, con il caso nativo Windows escluso
su Ubuntu.

Il profilo MCP abituale del Lenovo usa ora il client del commit
`3d3909c`. Prima e dopo il cambio di profilo, una nuova sessione ha
esposto 50 strumenti e letto campioni Core freschi dai tre nodi. Il
catalogo e le generazioni dei tre worker erano identici. La sessione
con il nuovo client ha riletto la ricevuta del trasferimento originale:
stato completato, 67.109.121 byte verificati e zero byte prenotati.
Il rilascio ha aggiornato il client Windows. La copia del modulo nel
worker installato rimane quella precedente.

Lo stesso profilo ha anche inviato a Ubuntu e Kali dati sintetici tramite
`execute_process`. Una richiesta con 42.700 byte di input e circa 256 kB
nel JSON, dovuti all'escaping, ha raggiunto entrambi i programmi. Tutti
hanno restituito codice 0 e lo SHA-256 atteso. In questa prova il canale
JSON ha superato la soglia osservata nel canale binario.

## Ripresa su Wi-Fi da Ubuntu a Kali

Il candidato `747ba28` ha pubblicato un file sintetico di **67.108.885 byte**
in 17 blocchi tramite il comando Core vincolato e OpenSSH via Wi-Fi. Ubuntu
ha ospitato l’autorità del trasferimento. I due endpoint hanno usato
database, worker e cartelle di prova, con profilo Full e quote attive.

1. Il primo server MCP ha creato il trasferimento e ha consegnato
   **8.388.608 byte**. La sessione stdio è stata chiusa.
2. Un nuovo client MCP su Ubuntu ha recuperato gli UUID originali degli
   endpoint e gli 8 MiB verificati. Ha eseguito Stop e Resume e il
   destinatario ha conservato i blocchi già ricevuti.
3. I contatori delle chiamate di avanzamento sommano **67.108.885 byte
   di payload**. Il prefisso è stato verificato alla ripresa e la
   pubblicazione ha prodotto SHA-256
   `fcedf8f917daec813444d182cc31521d6058351c72d6eb192aceb479d4aa1f6f`,
   identico alla sorgente. Il cleanup ha liberato le prenotazioni
   e il digest del file pubblicato è rimasto identico.

La prima prova ha raggiunto 36 MiB verificati entro il limite di 210 secondi
impostato nel banco di prova. Il secondo collaudo ha usato una finestra
più ampia e fino a otto blocchi per chiamata. Sono trascorsi **318,953
secondi** dall’invio del piano alla ricevuta di pubblicazione, inclusi
preparazione, chiusura del client, Stop e Resume. È una misura end to end
di una singola prova. Rimangono da qualificare, su questa rotta, l’avanzamento
autonomo senza client MCP e la ripresa da un altro computer.

La chiave e il listener usati dal collaudo erano temporanei. Il listener
accettava l’indirizzo Wi-Fi di Ubuntu e il comando Core del profilo
isolato di Kali.

Questo resoconto riguarda il [primo incremento](large-file-protocol.md),
sviluppato sopra l’head `85f559a` della PR #27. Non è un rollout produttivo né
il completamento del [piano per dataset grandi](large-file-transfers.md).

## Trasferimenti SSH nelle sei direzioni

Il successivo collaudo del checkout `e52914e`, con sorgenti corretti in
`b8e512b`, completa **sei trasferimenti fra i PC reali**. Ogni direzione usa un
file sintetico distinto per sorgente, di 67.109.121 byte (64 MiB + 257 byte).
Le [ricevute pubbliche](collaudi/2026-11-28-large-files-six-directions.json)
riportano digest, contatori binari, tempi e cleanup verificati.

| Direzione | Durata complessiva della prova |
| --- | ---: |
| Windows → Kali | 397,636 s |
| Kali → Windows | 156,503 s |
| Ubuntu → Windows | 39,906 s |
| Windows → Ubuntu | 26,964 s |
| Ubuntu → Kali | 358,143 s |
| Kali → Ubuntu | 121,310 s |

Tutti i file pubblicati hanno dimensione e SHA-256 corretti. Ogni trasferimento
copia batch da otto blocchi, otto blocchi e una coda da 257 byte. Nel primo,
il driver cambia journal e origine logica dopo otto blocchi: una sola chiamata
ricontrolla quel prefisso senza ritrasmetterne il payload; vengono copiati
soltanto i 33.554.689 byte restanti. Il cambio avviene **nello stesso processo
Python**: non è un crash del coordinatore o una migrazione fisica fra agenti.

Il driver usa le API Python del server e broker di controllo della fixture.
Lettura, scrittura e verifica dei blocchi usano il percorso binario SSH reale;
Ubuntu locale usa l'helper one-shot. Ogni sorgente invia e ogni destinatario
riceve esattamente due file, senza ricopie nascoste. Sono verificati i job di
export e pubblicazione con exit code 0 e cleanup confermato, il rehash dopo la
pulizia dello staging e l'assenza di prenotazioni residue. Solo dopo il drain
dei tre worker, tutti terminati con codice 0, vengono rimossi i tre nuovi TEMP.
I profili dei tentativi precedenti restano conservati.

La telemetria contiene 1.267 record senza errori. In questa campagna le chiamate
di scrittura verso Kali pesano maggiormente sui tempi; non è stata isolata la
causa fra rete, trasporto, fixture e disco. Le durate includono avvii degli helper
one-shot, controlli dei loro hash e verifiche, ma iniziano
dopo il bootstrap iniziale dei tre broker: **non sono un benchmark di throughput**.
Il timeout binario resta 30 secondi per RPC. I budget di osservazione del driver,
1.200 secondi totali e 120 senza progresso, sono verificati fra batch e possono
essere superati durante una batch in corso; non sono deadline rigide.
Il driver operativo e la telemetria integrale restano artefatti privati del
collaudo, identificati per hash: la ricevuta pubblica aggregata non costituisce
da sola un harness riproducibile su una nuova installazione.

Le quattro combinazioni CI Windows/Linux e Python 3.10/3.14 del commit
`e52914e` passano; la review Codex dello stesso head non ha rilievi aperti.
Sonar registra gate OK, zero bug, vulnerabilità e hotspot classificati e
41 rilievi attivi di manutenzione. La PR resta in bozza e non è installata.

## Qualificazione nativa dopo le correzioni

La prima qualificazione sotto si riferisce al commit `755a5f3`. Il controllo
successivo della [PR #28](https://github.com/Daniele-Cangi/Vincula/pull/28) ha
individuato un P1 nel recupero e un problema CI Windows 3.10, corretti nei sorgenti
`3138c75c161647c912e94ccc1182f9b67115f694` e verificati nuovamente:

| Prova dopo le correzioni | Risultato | Durata |
| --- | --- | --- |
| Suite completa locale | 646 test, 20 esclusioni, zero errori/fallimenti | 98,834 s |
| Ubuntu nativo, Python 3.14.4 | 137 test, 2 casi Windows esclusi, zero errori/fallimenti | 22,097 s |
| Windows nativo, Python 3.14.7 | 137 test, 1 caso POSIX escluso, zero errori/fallimenti | 35,622 s |
| Kali nativo, Python 3.14.10 | 137 test, 2 casi Windows esclusi, zero errori/fallimenti | 41,270 s |

Il bundle successivo è `4eb33121a9befc7ffacb98f4b5e91fb8154b81bcad9ede46448dfbda6b658c33`;
le [nuove ricevute](collaudi/2026-11-28-large-files-review-fixes.json) verificano
90 file. Tutti i nuovi TEMP sono rimossi dopo codice 0 e cleanup confermato;
le due prove native Windows della nuova lettura degli ack sono eseguite, non
saltate. La verifica hosted Windows 3.10 dell’head aggiornato resta distinta.

Il P1 si verificava dopo la scrittura durabile di un blocco e prima del suo
checkpoint SQL: il coordinatore poteva saltare quel blocco senza riparare il
ledger. Ora una verifica positiva registra il checkpoint nella stessa transazione
dei controlli aggiornati di cronologia, epoch e grant. Tre prove riproducono
checkpoint perso, Stop fra verifica e checkpoint e sostituzione della cronologia;
la ripresa completa la pubblicazione senza conteggi duplicati.

La CI iniziale Windows 3.10 aveva rilevato un `PermissionError(errno=13)` durante
la lettura dell’ack, dopo l’esecuzione del programma. La nuova lettura usa
`CreateFileW` con condivisione read/write/delete e controllo reparse, conserva
il codice Win32 e trasferisce la proprietà dell’handle una volta sola. Il
contratto di retry resta limitato alla lettura per i codici 32/33; non accetta
generici errori di accesso né rilancia programmi. Questa correzione non dimostra
retroattivamente la causa dell’evento fisico precedente, la cui diagnosi era persa.

Il commit dei sorgenti è `755a5f3a1a58e1ad87e23903cd91bea4357821e7`.
Il bundle finale è `03601cf1bd80c8df8fff51e2e992c763c33fe61237146ea01dcb3af3258199b9`:
88 file verificati prima dell’invio. Le [ricevute pubbliche](collaudi/2026-11-28-large-files.json)
includono SHA-256 di ogni file e risultati privi dei percorsi locali privati.

| Prova | Risultato | Durata |
| --- | --- | --- |
| Suite completa locale, Python 3.14.4 | 630 test, 18 esclusioni, zero errori o fallimenti | 95,295 s |
| Suite nativa Ubuntu, Python 3.14.4 | 121 test, zero esclusioni/errori/fallimenti | 17,733 s |
| Suite nativa Windows, Python 3.14.7 | 121 test, zero esclusioni/errori/fallimenti | 24,439 s |
| Suite nativa Kali, Python 3.14.10 | 121 test, zero esclusioni/errori/fallimenti | 29,566 s |

Ogni run usa `-B -W error`. Per i tre run nativi sono confermati codice 0 del
processo di test e del trasporto, conclusione dei worker e rimozione del nuovo
TEMP. Le precedenti evidenze fallite sono conservate separatamente.
Passano anche i due test del benchmark esistente e lo smoke MCP con profili
privati legacy e registro di tre nodi. Una sessione MCP reale verifica i 34 tool,
le annotazioni di sola lettura, l’opt-in e l’attestazione del worker.

Per ripetere la suite mirata su ogni macchina, dalla directory `agent` con un
Python provvisto delle dipendenze del runtime:

```text
python -B -W error -m unittest test_transfer_state test_transfer_storage test_transfer_wire test_large_transfer_plans test_large_transfer_server test_large_files_runtime test_windows_launch_ack -v
```

Per le correzioni di review aggiungere i moduli `test_large_file_checkpoint` e
`test_launch_ack_io` allo stesso comando (137 metodi complessivi).

La CI e la review della PR rimangono controlli separati sull’head pubblicato.

## Verifiche e perimetro

Le suite usano file sintetici, cartelle e database temporanei, worker nativi
separati e processi creati dalla fixture. Non modificano servizi, credenziali,
configurazioni desktop o helper installati. I nodi di produzione restano sulla
versione precedente. Le suite native sono lanciate sui PC fisici mediante le
rotte Core già autorizzate; gli endpoint di ciascun trasferimento di test sono
nello stesso profilo temporaneo con identità distinte. **Non è una prova di
trasferimento di dati fra i tre PC tramite il nuovo protocollo SSH.**

Il caso completo crea un file sintetico oltre 64 MiB, ne prepara l’export con un
vero job, verifica e trasferisce 17 blocchi e pubblica il risultato con un altro
job. Il primo blocco passa in entrambe le direzioni attraverso la vera CLI
binaria da 4 MiB. Su Windows il test usa l’esatto comando `py.exe -3` del
trasporto; gli altri blocchi passano direttamente al dispatcher per isolare i
controlli del ledger. Hash complessivo, codici di uscita, cleanup dei processi
e conservazione del file finale dopo eliminazione dello staging sono verificati.

Sono coperti anche:

- `ask` con digest esatto dell’intento e del contenuto, `full`, cambio di grant,
  scadenza, quote e prenotazioni concorrenti;
- ripresa dei blocchi verificati, contenuto corrotto, sorgente cambiata, spazio
  insufficiente simulato, mancata sovrascrittura e ricevuta persa;
- Stop durante attività del pool, tentativo ancora in coda, vecchio job già
  concluso, ripresa esplicita e recupero del cleanup senza esito registrato;
- cambio della cronologia del nodo fra transazioni e fra argv del Core e helper;
- punto di pubblicazione durabile prima/dopo Stop, revoca e ricevuta tardiva;
- ACL applicate alla creazione, sostituzione della directory di pubblicazione,
  sidecar interrotto, cleanup per identità senza eliminare il file finale;
- limite comune per verifica e copia in una chiamata MCP, cursore lineare,
  riapertura del coordinatore, peer offline e repliche in conflitto;
- framing troncato, duplicati JSON, dimensioni e digest errati, operazioni non
  ammesse e lettura senza dipendere da EOF.

I test di esaurimento spazio, cambio origine, mancato ack e cambio cronologia
sono fixture controllate, non guasti fisici introdotti nei tre sistemi.
Il recupero del tentativo senza esito usa la prova Core di mancato avvio;
non introduce un nuovo SIGKILL del servizio produttivo. I test di sicurezza
Windows con mock non sostituiscono l’esecuzione nativa delle operazioni reali.

## Problema Windows riprodotto e correzione

Il primo bundle `438e292ee218b9b7e01512e6f5f65fa992041b886f99999a89f6e2d5abf70295`
ha superato 111 controlli su Ubuntu. Windows ha prodotto cinque errori e sei
fallimenti, tutti riconducibili al medesimo rifiuto dell’identità della sorgente
prima della preparazione. Il driver si è fermato senza avviare Kali; ha
conservato la fixture Windows e i diagnostici privati, senza ripetere la suite.

Un probe separato su un file sintetico da due byte, su Windows Python 3.14.7,
ha confermato che solo `ctime_ns` differiva: `lstat` restituiva il timestamp di
creazione, mentre `fstat` restituiva quello di modifica dei metadati. Identità
del volume, inode e dimensione erano uguali. Il comportamento corrisponde alla
[segnalazione CPython #157671](https://github.com/python/cpython/issues/157671).

La cattura iniziale usa ora lo stesso handle protetto e `fstat` delle verifiche
prima e dopo la copia. Non sono stati eliminati campi, arrotondati timestamp o
soppressi controlli. Le due regressioni distinguono la divergenza della sola API
dal cambiamento reale del timestamp dell’handle, che deve ancora negare l’export.
La nuova qualificazione usa un bundle diverso, verificato contro ogni file
corrente; non riutilizza né modifica la precedente evidenza fallita.

Il successivo bundle `050e676f75cbe8eb57d78177b2c211cd939b5d88c84a29fe63f7aa7b611652f1`
ha superato 113 test su Ubuntu. Su Windows sono rimasti un errore nel recupero
del sidecar e un avvio Core non confermato; anche questo run si è fermato prima
di Kali. Il recupero confrontava `fstat` con gli identificatori memorizzati da
`DirEntry.stat`, che su Windows sono nulli. Ora usa un nuovo `os.stat` senza
seguire link, mantenendo le verifiche di identità e proprietà; una regressione
simula gli identificatori nulli della cache.

L’avvio non confermato ha prodotto la sola diagnosi generica preesistente; la
causa esatta non era registrata e **non è dichiarata risolta**. Il Core registra
ora classe e codici numerici dell’errore, senza percorsi o testo arbitrario.
Soltanto errori Windows di sharing/lock 32 e 33 fanno riprovare la lettura dello
stesso ack privato entro il termine già esistente; nessun programma viene
rilanciato. JSON invalido, permessi negati e altre anomalie rimangono errori
incerti. I test di questa gestione usano un orologio controllato; non dimostrano
che l’evento osservato fosse uno sharing violation.

## Lavoro ancora necessario

Il primo collaudo SSH reale Windows→Kali ha consegnato tutti i 17 blocchi e
superato la ripresa emulata dopo otto blocchi, ma il driver ha segnalato un errore
mentre il job concludeva la pubblicazione. L’audit successivo, con database in
sola lettura e hash del file sintetico, conferma: file Kali pubblicato di
67.109.121 byte, SHA-256 uguale alla sorgente, job terminato con codice 0 e
cleanup attestato. Il coordinatore tentava di prenotare nuovamente l’endpoint
già terminale. La correzione `b8e512b` attende `publishing` e riconcilia soltanto
il rifiuto terminale esatto mediante una ricevuta valida, conservando il progresso.
Otto regressioni e la suite completa aggiornata (654 test, 20 esclusioni) passano.

Il secondo run, su nuove cartelle sintetiche, avanzava ma è stato interrotto dal
limite di osservazione del driver di 360 secondi. L’ultimo snapshot precedente
alla chiamata mostrava 15 blocchi e cursore 15; non viene presentato come conteggio
fisico finale. Serve misurare separatamente handshake, bootstrap e controlli
aggiuntivi della fixture prima di attribuire la durata al prodotto. Le
[ricevute della storia del collaudo](collaudi/2026-11-28-large-files-network-first.json)
distinguono dati consegnati, errore di controllo e mancato completamento del run.
I worker sono drenati, lo staging e le prenotazioni sono conservati. Quei due
tentativi non qualificano le sei direzioni; la nuova campagna sopra usa profili
distinti, telemetria per RPC e un budget di osservazione esplicito. Non viene
presentata come un miglioramento prestazionale rispetto ai run precedenti.

Prima del rollout restano CI e review dell’head documentale finale e una prova
distinta con coordinatore realmente interrotto e ripresa da un’altra origine
fisica. La ripresa emulata non sostituisce questa prova. Controller durevole,
relay con quote persistenti, pulizia esplicita dei parziali abbandonati e benchmark
restano separati. Nessun vantaggio di throughput o di calcolo è dichiarato da
questi test.
