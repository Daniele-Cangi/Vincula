# Rollout Core e cataloghi del 26 novembre 2026

La release `ed40e6fadf606c4a575abd0125ad95ec44848560`, già unita e revisionata nelle PR #21–24, è installata su Ubuntu, Windows e Kali. Il [resoconto strutturato](collaudi/2026-11-26-rollout-core.json) registra nove esecuzioni riuscite: ogni origine usa il proprio profilo MCP configurato e avvia un nuovo programma su ciascuno dei tre nodi. Ogni richiesta mantiene un UUID ripetibile; il log sintetico e il codice di uscita **7**, scelto intenzionalmente, coincidono con l'esito strutturato `reason: exit`, `started: true`.

| Origine | Ubuntu | Windows | Kali | Contesto verificato |
| --- | --- | --- | --- | --- |
| Ubuntu | Passato | Passato | Passato | Nuovo client MCP con il profilo installato |
| Windows | Passato | Passato | Passato | Task dell'utente `Interactive/Limited`, stesso profilo installato |
| Kali | Passato | Passato | Passato | Client MCP senza variabili grafiche e con socket SSH personale inesistente |

Il primo tentativo da Windows attraverso una sessione SSH entrante aveva raggiunto i nodi per leggere lo stato, ma la richiesta nativa verso Ubuntu era scaduta prima della creazione del lavoro. Il collaudo nella sessione utente normale ha poi completato le tre richieste con gli stessi UUID, senza modifiche al trasporto di prodotto. Questa prova non certifica il controller Windows headless né la risoluzione del timeout nel contesto SSH annidato.

## Distribuzione e cataloghi

I sorgenti provengono esclusivamente dall'albero Git indicato nel resoconto: 130 file tracciati, più il pin host pubblico esistente già verificato. Il compilato Windows proviene dal precedente collaudo nativo, con sorgente C# identico e digest/numero di byte confrontati prima della copia. Un gate con token Medium ha verificato lettura, import del server e scrittura negata del codice; nessun processo GUI è stato avviato da quel gate.

I puntatori MCP dei tre PC e le icone delle due app puntano alla nuova release. Su Ubuntu il launcher grafico usa per default lo stesso catalogo del Core, rispettando un eventuale `VINCULA_NODE_REGISTRY` esplicito. Su Windows MCP e app usavano già lo stesso catalogo locale; anche Kali mantiene il proprio catalogo comune. Le rotte restano specifiche dell'origine: i percorsi di una macchina non sono copiati sulle altre.

La CLI usata dalla GUI Ubuntu autentica Windows e Kali, confronta gli UUID, trova i sei helper compatibili su disco e osserva `full` con esecuzione generale abilitata. I risultati `worker: unverified` e `desktop: unchecked` restano corretti per questa azione: il funzionamento dei lavori è dimostrato dal collaudo MCP distinto. La rotta legacy Windows→Ubuntu resta operativa per MCP e funzioni esistenti; la nuova azione **Verifica nodo** richiede invece una rotta esplicita, come documentato nel catalogo GUI.

Le finestre operative già aperte sono rimaste in esecuzione per conservare la condivisione. La nuova GUI sarà caricata alla successiva apertura: questo collaudo non sostituisce la verifica visiva delle finestre aggiornate in produzione. Il primo cambio del collegamento Windows ha incontrato un errore nativo di accesso; il rollback ha preservato i puntatori. Una fixture su copie ha verificato la pubblicazione nello stesso volume con descriptor conservato prima dell'attivazione riuscita. Non sono stati cambiati i permessi per aggirare l'errore.

## Identità di servizio Kali

L'operatore ha autorizzato una sola installazione sudo locale del [controller Linux](controller-identity.md), usando il medesimo sorgente verificato di Ubuntu. Sono stati controllati metadati della credenziale systemd, copia del sorgente in directory root privata, unità abilitata e attiva, socket dell'account e firma della chiave pubblica.

La sola chiave pubblica di questo provider è stata aggiunta ai file autorizzati esistenti di Ubuntu e Windows. Le preimmagini sono state confrontate, salvate in backup e conservate come prefisso dei file; owner, ACL e autorizzazioni precedenti sono rimasti invariati. Nessuna chiave privata è stata letta da Python, copiata fra macchine o inserita nel resoconto.

Le due rotte in uscita di Kali usano ora `/etc/vincula/controller/1000/identity.pub` e `/run/vincula-identity-1000/agent.sock`. Il suo profilo MCP avvia direttamente il server e non passa più dal bootstrap dell'agente SSH grafico. Le connessioni preliminari e il collaudo MCP finale riescono con socket personale volutamente inesistente; nel client MCP sono state rimosse anche `DISPLAY`, `WAYLAND_DISPLAY`, `XAUTHORITY` e `DBUS_SESSION_BUS_ADDRESS`. Non è stato necessario aprire popup o sbloccare le chiavi personali.

Non è stato eseguito un nuovo riavvio né un logout di Kali. L'abilitazione dell'unità e questo test senza ambiente grafico non sostituiscono una futura prova di boot del nuovo ruolo controller. Rimane valida, con il proprio ambito, la precedente [prova dopo boot del Core ricevente](collaudo-core-headless.md).

## Conservazione e lavoro rimanente

I sei helper erano già identici alla release distribuita: non è servita una migrazione del database o un riavvio dei worker. Il task worker Windows, trovato fermo, è stato avviato; alla fine non restano lavori di prova attivi. Le policy `full` e l'opt-in nativo sono invariati. I processi dell'app Windows e di Deskflow conservano gli stessi PID. Nessun riavvio di PC è stato eseguito.

Il codice degli inviti e della verifica dei nodi è ora disponibile nelle release installate. Restano distinti l'autorizzazione iniziale automatizzata di un nuovo computer, il provider Windows headless, la migrazione delle rotte legacy necessarie alla nuova verifica e il collaudo visivo delle GUI riaperte. Il desktop multinodo richiede ancora provisioning dei trasporti, fiducia TLS, consensi e integrazione del motore nelle app; questi risultati MCP non lo attivano.

## Profili MCP allineati il 12 dicembre 2026

I profili MCP salvati su ASUS TUF, Lenovo e Kali puntano a Core
`b5b3ca9246c8c48c887891241953788fcc311c86`. L’aggiornamento del profilo
Kali ha cambiato l’entrypoint del solo server Vincula, conservando il
catalogo, le sessioni già aperte e il worker di sistema.

Ogni nuovo client ha rilevato 50 strumenti e ha completato un lavoro
SHA-256 su ciascun PC, per nove combinazioni origine–destinazione. Ogni
lavoro ha restituito l’hash atteso e il codice di uscita `0`. In una
seconda sessione per ciascuna origine, `read_process` ha recuperato
tutti i nove lavori già conclusi. Le 27 riletture hanno mantenuto gli
UUID originali, il risultato e il codice di uscita.

Questa prova verifica i profili MCP usati dalle nuove sessioni. Il
worker di sistema di Kali era ancora sulla versione precedente
`dc123ad`. Il suo aggiornamento e il collaudo dei pacchetti desktop
sulle app installate restano separati.

## Rollout e recupero dei worker sul Core 1714311

Il rilascio `1714311bba6f45ec418c395635954faabdb68a6a` è stato
installato sui tre worker e impostato nei tre profili MCP. Da ogni PC
una nuova sessione ha rilevato 50 strumenti e letto le risorse degli
stessi tre nodi. Le nove letture hanno restituito il volume Core e un
worker disponibile. Il Monitor sul Lenovo ha raccolto tre serie
storiche per il disco e ha conservato la directory Prometheus esistente.
Nessuno dei PC è stato riavviato.

Sul Lenovo il profilo MCP abituale aveva già verificato la correzione SSH
della PR #76 con un piano SHA-256 su tutti e tre i PC. Il Monitor ha
osservato il rilascio delle prenotazioni. Da tre nuove sessioni, una per
PC, sono stati riletti gli stessi tre lavori con gli UUID, i codici di
uscita e l'impronta del piano originali.

I test seguenti sono stati ripetuti su ASUS TUF e Kali usando il runtime
esatto di quel rilascio in directory temporanee private. In ciascuna
prova è stato interrotto solo il worker creato dal test.

```bash
PYTHONPATH=agent python3 -m unittest \
  test_worker_concurrency.WorkerConcurrencyTests.test_crash_two_guardians_reconciles_only_scoped_receipts_and_never_relaunches \
  test_process_runtime.ProcessRuntimeTests.test_sigkill_worker_then_restart_cleans_tree_without_reexecution
```

Entrambe le prove sono passate su entrambe le macchine. Il worker
sostitutivo ha riconciliato gli esiti e la pulizia dei processi di prova.
La ripetizione degli UUID originali ha restituito `unconfirmed` dove
mancava una ricevuta finale. I programmi non sono stati rieseguiti.
Sul Lenovo sono passati anche i due test di esecuzione seriale
predefinita e di arresto con svuotamento dei soli lavori già in corso.
Questi test esercitano worker isolati sulla macchina reale. Il
collaudo di un riavvio dell'intero PC rimane una prova distinta.

## Recupero del collegamento TUF–Lenovo del 12 dicembre 2026

Il TUF aveva segnale sulla porta Ethernet e la propria rotta diretta verso
il Lenovo. Il Lenovo, interrogato via MCP dal profilo abituale di Kali,
riportava Ethernet scollegata, l'indirizzo della docking assente e Wi-Fi
attivo. La risoluzione del vicino Ethernet dal TUF è fallita e il test
TCP verso SSH è terminato prima dell'autenticazione.

Sul TUF, un lavoro MCP ha attivato il
[listener Wi-Fi per i peer associati](wifi-ssh-listener.md)
con i due peer già autorizzati. Il lavoro è terminato con codice zero.
Il timer utente e il socket Wi-Fi risultavano attivi anche al controllo
successivo. Il socket Ethernet era ancora aperto sul TUF.

Sul Lenovo, MCP ha avviato la console di installazione tramite la
richiesta amministrativa prevista da Windows. Il controllo successivo
riportava ancora assenti l'[attività pianificata per il Wi-Fi](windows-wifi-firewall.md)
e la directory protetta dell'installazione.
Il test TCP dal TUF alla porta SSH del Lenovo via Wi-Fi è scaduto.
La disponibilità MCP del Lenovo è stata verificata dal solo percorso
Kali→Lenovo durante questa prova.

Una prova avviata sul Lenovo via MCP ha autenticato il TUF attraverso
il listener Wi-Fi, con la chiave e il pin host già usati sul collegamento
Ethernet. Un comando di prova ha restituito il testo atteso e codice zero.
La prima prova ha usato opzioni SSH temporanee. Sul Lenovo è stato
poi preparato il supporto Desktop con le rotte alternative e ne sono
stati verificati il manifesto e le impronte dei 16 moduli.

Su una copia del catalogo, la voce legacy del TUF è stata convertita in
una rotta esplicita con lo stesso account, la stessa chiave del client e
la chiave host consensualmente registrata per Ethernet. Con il cavo
indisponibile, il codice di riconnessione ha restituito `reconnected`,
ha promosso il percorso Wi-Fi dopo autenticazione e ha conservato
Ethernet come alternativa. Il catalogo in uso e il file originale
delle chiavi host sono rimasti invariati. Il supporto preparato
non è stato attivato sull'app in uso.

Per qualificare il recupero restano da verificare la prima esecuzione
dell'attività Windows, l'autenticazione SSH TUF→Lenovo e l'avvio del gruppo
Desktop dalla configurazione installata. La prova su una seconda rete
Wi-Fi resta aperta. Nessun sistema è stato riavviato.

Su Ubuntu sono passati 95 test mirati, con due test saltati, per il
listener Wi-Fi, il trasporto SSH Desktop, l'associazione dei nodi e il
coordinatore del gruppo. La prova applicativa sui tre PC resta distinta.

Il supporto Desktop è poi stato attivato sui tre PC con il gruppo fermo.
Sul Lenovo la GUI conserva un proprio catalogo, così il profilo MCP
precedente continua a leggere il proprio. Il primo avvio della GUI
aggiornata si è fermato prima della richiesta GNOME, perché il coordinatore
del pacchetto caricava una versione precedente del supporto e otteneva
impronte diverse tra Lenovo e i client Linux.

La build corretta ha verificato l'impronta di tutti e tre i nodi nel
precontrollo del gruppo ed è stata aperta dalla stessa icona del Lenovo.
Il precontrollo conferma il canale di controllo. La prova del canale
Deskflow, del consenso Wayland e dell'uso di mouse e appunti resta aperta.
Al nuovo controllo, Windows non rilevava ancora l'adattatore Ethernet
USB della docking.

Il controllo del firewall sul Lenovo ha trovato attiva la precedente
attività Wi-Fi, dedicata a Kali. Le regole attive osservate sui porti SSH
e Deskflow non includevano l'indirizzo Wi-Fi del TUF. L'anteprima della
nuova policy ha prodotto quattro regole per i due peer. La transizione
dalla precedente attività resta da applicare con autorizzazione
amministrativa locale.

Il task Core `Vincula Agent Worker` era fermo. È stato avviato tramite
Utilità di pianificazione e una nuova esecuzione via MCP ha restituito
il testo atteso. L'applicazione Desktop e il task Core usano cicli di
vita indipendenti.
