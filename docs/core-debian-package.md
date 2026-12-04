# Pacchetto Debian del Core

`tools/build_core_deb.py` produce un `.deb` con sorgenti Core verificati e un
entrypoint OS per SDK MCP opzionale e per le due fasi dell'[installer Linux](linux-node-install.md).
Il builder legge soltanto oggetti Git del commit scelto tramite il
[builder del rilascio](core-release-builder.md); modifiche locali e test non
entrano nel pacchetto. Non installa il pacchetto né modifica nodi, servizi o rete.

## Creazione e contenuto

Servono Python e `dpkg-deb` con supporto `--root-owner-group`. La destinazione
deve essere un percorso assoluto canonico, terminare in `.deb`, avere un parent
esistente ed essere assente. Nome e versione seguono la sintassi Debian e non
possono introdurre opzioni o righe nel file di controllo.

Come Git, `dpkg-deb` viene risolto a un eseguibile assoluto dal PATH
dell'operatore, escludendo directory relative, directory corrente e repository
sorgente, anche attraverso link. Un programma inserito nel repository non può
sostituire lo strumento che produce l'archivio.

La stessa qualificazione vale per il PATH del processo `dpkg-deb` e dei suoi
strumenti figli, incluso `tar`: contiene solo directory assolute risolte,
esistenti e fuori dal repository, escludendo la directory corrente stessa.
Le directory installate sotto la home restano disponibili anche avviando il
builder dalla home o da `/`. `HOME` e `TMPDIR`
del solo processo di produzione puntano allo staging privato; l'ambiente
dell'operatore resta invariato. Si conservano locale fisso e, se presente,
`SOURCE_DATE_EPOCH` come secondi Unix ASCII non negativi entro il limite signed
64 bit. Gli altri override non vengono ereditati. In particolare,
[GNU tar documenta le opzioni predefinite da `TAR_OPTIONS`](https://www.gnu.org/software/tar/manual/html_section/using-tar-options.html)
e [dpkg-deb documenta gli override di compressione e dei percorsi](https://manpages.debian.org/trixie/dpkg/dpkg-deb.1.en.html#ENVIRONMENT):
queste variabili non devono trasformare i dati del repository in comandi o
alterare l'archivio prodotto.

```bash
python3 -B tools/build_core_deb.py --revision COMMIT_COMPLETO \
  --version 0.1.0-1 --destination /percorso/vincula-core_0.1.0-1_all.deb
```

Il risultato riporta commit, SHA256 del pacchetto e i due pin del manifest.
Il manifest e i payload restano gli stessi del rilascio Git. Per il formato
canonico prodotto dal builder, pin dei byte originali e pin legacy del servizio
coincidono. Non viene sostituita una destinazione comparsa nel frattempo.

Il pacchetto contiene:

- `/usr/lib/vincula-core/source`: moduli, requisiti e licenze del rilascio, con
  `_release-manifest.json` invariato;
- `/usr/bin/vincula-core`: wrapper sottile con il pin del manifest incorporato.

Proprietario e gruppo nell'archivio sono `root:root`; directory e wrapper hanno
modo `0755`, gli altri file `0644`. Non sono presenti cache Python, unità
systemd o script `preinst`, `postinst`, `prerm` e `postrm`. Costruzione ed
estrazione non avviano processi Core o modificano configurazioni OS.
Il pacchetto dichiara `python3 (>= 3.10)` e `systemd`; il builder non installa
queste dipendenze. Raccomanda `python3-venv` per il ruolo controller opzionale
e `python3-cryptography` per l’associazione con ticket Core.

## Uso dopo l'installazione autorizzata del pacchetto

Un operatore o il gestore dei pacchetti deve prima verificare e installare il
`.deb` attraverso il normale canale fidato. Questo passaggio rende il codice
dell'entrypoint protetto dal sistema operativo; il builder non fornisce firme
APT né un nuovo canale di distribuzione fidato.

Avvia la predisposizione Professional dal terminale dell’account che
eseguirà il worker.

```bash
vincula-core provision --profile full
```

Il pacchetto verifica l’installazione locale, prepara il runtime con i
permessi dell’account e invoca una sola volta il proprio comando
amministrativo tramite il `sudo` di sistema. Questa fase installa il
servizio e collega il file di chiavi OpenSSH gestito all’account del
worker. Devono essere già disponibili `sudo` e un server OpenSSH con
configurazione compatibile. Le credenziali eventualmente richieste da
`sudo` vengono immesse direttamente nel suo prompt.

Lo stesso comando riprende la preparazione con il profilo originale se
l’elevazione è stata annullata. Se il servizio OpenSSH standard di
Debian o Ubuntu è in esecuzione, `provision` verifica la configurazione
e la ricarica durante la stessa operazione. Un listener fermo applica
la configurazione al suo prossimo avvio. Un servizio personalizzato
richiede l’attivazione prevista dall’amministratore. Il risultato JSON
riporta questi esiti in `ssh_configuration.reload_status`.
L’associazione verifica poi il collegamento effettivo prima di
pubblicare il nodo. Il comando
`provision --profile ask` prepara invece il profilo generico Ask,
che conserva le approvazioni per i lavori.
[Ricaricamento OpenSSH](https://man.openbsd.org/sshd.8#DESCRIPTION)

### Fasi separate

Per un’installazione gestita o un host con una procedura amministrativa
diversa, le fasi restano disponibili separatamente. Esegui `prepare`
dall’account che eseguirà il worker.

```bash
vincula-core prepare --profile full
```

Il wrapper sceglie sorgente e pin dal pacchetto, senza farli ricopiare
all'operatore, e richiama `linux_install.main`. Il profilo `ask` resta disponibile
con approvazione esatta dei lavori; `full` mantiene l'esecuzione generale
preautorizzata. Home, interprete e PATH derivano dal proprietario, come
nell'installer esistente. Gli override `--python`, `--worker-path` e
`--discovery-node-id` restano facoltativi nella fase `prepare`.

**Non eseguire `prepare` con sudo:** il wrapper rifiuta il proprietario root,
così l'elevazione non può scegliere accidentalmente un altro account o home.
La fase amministrativa resta esplicita, con lo stesso profilo:

```bash
sudo /usr/bin/vincula-core install --owner nomeutente --profile full
```

Per predisporre un ricevente Professional, l’installer può collegare
anche il file OpenSSH gestito all’account del worker durante la stessa
operazione amministrativa.

```bash
sudo /usr/bin/vincula-core install --owner nomeutente --profile full --link-openssh
```

Il controllo preliminare usa il parser del server OpenSSH e conserva i
file di autorizzazione esistenti. Dopo aver verificato il worker,
l’installer pubblica l’estensione del solo account e conserva il backup
della configurazione precedente. Per applicare subito la configurazione a
un listener standard già attivo, aggiungi `--reload-openssh`. L’associazione
verifica poi la connessione reale. [Regole `Match` di OpenSSH](https://man.openbsd.org/sshd_config#Match)

### Associa il ricevente Professional

Quando il worker Full è già attivo, OpenSSH ha caricato la configurazione
gestita e Discovery è installato, il proprietario usa il ticket temporaneo
ricevuto dal controller. Su Ubuntu, apri **Aggiungi nodo → Associa questo PC**,
seleziona il file, verifica UUID e indirizzo del controller e premi
**Associa con accesso Full**. Il controller associato
può eseguire programmi con i permessi OS dell’account del worker.

Su una macchina senza interfaccia grafica il proprietario usa lo stesso
ticket dalla CLI:

```bash
vincula-core join < /percorso/privato/ticket.json
```

Il comando opera come proprietario e conserva UUID, registro, database e
worker in uso. Verifica che il controller abbia approvato lo stesso pacchetto
e aggiunge soltanto la sua chiave pubblica al file gestito da Vincula. Usa
l’indirizzo locale della connessione autenticata al controller e la chiave
host pubblica Ed25519 di OpenSSH. Per listener personalizzati accetta
`--ssh-port` e `--host-key`. Con una configurazione Discovery personalizzata
accetta `--discovery-python` e `--discovery-state`.

`offer_submitted` indica che il ricevente ha consegnato i dati al controller.
Il nodo compare nel catalogo MCP dell’origine dopo l’esito `active` del
controller, che verifica identità, Full e raggiungibilità via SSH.

Il wrapper lavora con i permessi del proprietario. Dopo un aggiornamento,
`join` usa il pin del pacchetto da cui viene eseguito. Verifica gli helper
installati e, quando il pin differisce da quello iniziale, richiede una
ricevuta fresca dello stesso worker per quegli helper. Conserva l’intento
di installazione, il database e gli UUID originali. Se il nuovo rilascio è
ancora in preparazione, completa prima l’attivazione del worker.

L'entrypoint usa `/usr/bin/python3 -I`, disabilita la scrittura di bytecode prima
di importare il Core e aggiunge soltanto la directory OS fissa dei moduli.
Prima dell'import verifica pin del manifest, payload, proprietario root e
assenza di scrittura per gruppo/altri sugli antenati e sulle eventuali cache.
Non importa il checkout dell'operatore o i moduli della sua copia privata nel
processo amministrativo. Il worker continua a operare con l'account scelto.

## Confini attuali

Il pacchetto avvia in sequenza le fasi proprietario e amministratore
quando si usa `provision`. La fase `install` può collegare il file
gestito OpenSSH all’account.
L’associazione gestisce le chiavi e verifica le rotte. Il firewall resta
di competenza dell’installazione di rete. Il ruolo controller opzionale usa
`vincula-core prepare-sdk` e il comando stabile `vincula-core mcp-serve`: vedere
[SDK del controller](controller-sdk.md). Il comando `join` copre le installazioni
Linux Full e l’app Ubuntu può importare un ticket generato
[dall’app Windows o Ubuntu](professional-discovery.md#aggiungi-un-nodo-da-desktop).
Il ricevente Windows usa la procedura Professional della propria app.

Gli esiti di preparazione/installazione del ricevente conservano `ready: false`, `ssh_ready: false`,
`execution_verified: false` e `headless_verified: false` fino ai rispettivi
collaudi. La creazione del `.deb` da sola non rende il nodo associato o remoto
utilizzabile dagli agenti.

## Verifica riproducibile

```bash
python3 -B -m unittest discover -s tools -p test_build_core_deb.py -v
```

I test costruiscono e ispezionano veri archivi temporanei: proprietà, modi,
manifest e payload, assenza di script di manutenzione e cache, entrypoint
isolato e nessuna sostituzione di artefatti preesistenti. I controlli delle
deleghe usano un installer fittizio; nessun test installa il pacchetto o unità
di sistema. I test Debian vengono saltati quando `dpkg-deb` o Linux mancano.

### Collaudo su un ricevente nuovo

Il pacchetto del commit `86618af` è stato installato in una VM Ubuntu
24.04 avviata da un’immagine Canonical firmata. Il comando
`vincula-core provision --profile full` ha registrato e avviato il
worker systemd e ha collegato il file di chiavi gestito alla
configurazione OpenSSH del proprietario. La prova ha usato il `sudo`
reale della VM, con elevazione già autorizzata per l’account di
collaudo. La ripetizione del comando ha conservato l’UUID dello stato
e la generazione del worker. La chiave SSH preesistente è rimasta
utilizzabile e il worker ha eseguito un primo programma nativo con
codice di uscita 7.
[Immagine Canonical Ubuntu Minimal 24.04](https://cloud-images.ubuntu.com/minimal/releases/noble/release-20261203/)

Dopo un ricaricamento esplicito di OpenSSH all’interno della VM,
Discovery 0.13.0 e il ticket di gruppo hanno associato il ricevente
a due controller in loopback. Il proprietario ha presentato una sola
volta il ticket al comando `vincula-core join`. Entrambe le sessioni
MCP già aperte hanno visto il catalogo passare da tre a quattro
nodi. Dalla prima è stato avviato un programma Full e dalla seconda
sono stati letti il marker e il codice di uscita 7 dello stesso
lavoro `53adf5e2-e3a3-4832-8103-c5f2febe1345`. Il worker originale
era ancora attivo dopo l’associazione. Il collaudo ha usato il
manifest Core `dea0256f920b9ce585131f29abb13f10508b6144ba43193b3c494f7fbe8d068c`.

Con il pacchetto del commit `f985af0`, la verifica è stata ripetuta
da una nuova immagine Ubuntu 24.04. `provision` ha registrato
`ssh_configuration.reload_status: reloaded`. Il servizio OpenSSH
ha conservato il PID principale e l’ID di invocazione. Una sessione
autenticata prima dell’installazione ha continuato a scambiare dati
dopo il ricaricamento. È rimasta utilizzabile anche la chiave SSH
già registrata.

La stessa prova ha associato il nodo ai due controller attraverso
Discovery 0.13.0 subito dopo la predisposizione. Le due sessioni MCP
già aperte hanno visto il quarto nodo e hanno avviato e letto da due
origini lo stesso lavoro Full `618fadac-0ff8-407f-ad27-cb6b498fdb2a`,
con uscita 7. Il manifest del pacchetto era
`207ec08f47a34e78185bcaa10df1ccf4c83d7717922d25263ced4d8976d0fe36`.

### Collaudo dopo l’avvio senza login

Una copia isolata della VM già predisposta con il pacchetto `f985af0`
è stata spenta e avviata a freddo. Il proprietario aveva registrato
una chiave di collaudo vincolata al comando Core. Il journal del boot
mostra il worker attivo a 6,754 secondi e la prima autenticazione
SSH a 9,617 secondi, con quella chiave. Prima dell’autenticazione il
journal di logind non registra sessioni utente. La VM era priva di
display manager.

Il client MCP esterno ha ottenuto la stessa identità Core e una
nuova generazione del worker. Ha eseguito un lavoro nativo Full
`01dbefb4-8d24-4af9-b9b7-d025159f7956` con uscita 7. Una seconda
sessione MCP ha letto lo stesso risultato e quello del lavoro
`618fadac-0ff8-407f-ad27-cb6b498fdb2a` salvato prima del riavvio.
La prova PTY ha inviato input dopo la riconnessione allo stesso
terminale `058da953-a69a-493c-8c74-c5ce8dd9493a` e ha letto
l’output a partire dall’offset conservato, con uscita 7.

Il primo avvio di prova aveva già eseguito il programma tramite
il worker ma il programma di verifica si era fermato con uscita 1
su un’opzione CLI di `loginctl` assente in Ubuntu 24.04. La prova
riportata sopra usa un secondo avvio e il controllo del journal.
