# Preparare un nuovo runtime Core locale

`agent/local_setup.py` riunisce la preparazione del database, dei 27 helper,
del catalogo locale e dei permessi del proprietario. Il software genera e
conserva gli UUID: non richiede all'agente di scegliere indirizzi, chiavi o
identificativi. La scelta iniziale è `ask` oppure `full`.

Questo incremento prepara lo stato locale. L'avvio del worker, il servizio OS
e la connessione SSH autenticata restano fasi distinte: `ready` rimane `false`.
Non è ancora il flusso completo di associazione automatica di un nuovo PC.

## Una scelta del proprietario

Dalla radice di un rilascio fidato, usando il suo ambiente Python:

```sh
python -I -B agent/local_setup.py --profile full
```

Su Windows usare l'interprete dell'ambiente che contiene le dipendenze Core,
incluso pywin32. Non servono una sessione grafica o le password degli altri PC.

| Profilo | Esecuzione nativa | Approvazione dei lavori |
| --- | --- | --- |
| `ask` | Abilitata | Richiesta esatta approvata dal proprietario prima dell'avvio |
| `full` | Abilitata | Preautorizzata entro i permessi OS dell'account |

La scelta riguarda questa nuova installazione. Il comando non cambia il
profilo di runtime preesistenti e non registra preventivamente i programmi.

I percorsi standard derivano dal contesto locale:

| Sistema | Stato dei lavori | Catalogo predefinito |
| --- | --- | --- |
| Linux | `~/.local/share/vincula-jobs` | `${XDG_CONFIG_HOME:-$HOME/.config}/vincula/nodes.json` |
| Windows | `%LOCALAPPDATA%\Vincula-Jobs` | `%LOCALAPPDATA%\Vincula\nodes.json` |

Il catalogo rispetta l'override locale `VINCULA_NODE_REGISTRY` già esistente.
`--state-root`, `--catalog` e `--label` sono opzioni per l'installatore o
l'operatore; non sono informazioni che ogni agente deve reinserire.

Le opzioni file esistenti rimangono esplicite: `--grant ALIAS DIRECTORY`,
`--write-grant ALIAS DIRECTORY`, `--file-access`, `--copy-metadata` e
`--endpoint-binding`. Senza questi opt-in il setup non li abilita.
Si applicano le stesse [regole del proprietario](node-owner-access.md).

## Risultato e ripresa

Il comando restituisce JSON. Un risultato `configured` certifica lo stato
locale preparato, con `helpers_prepared: 27`; non certifica un worker attivo,
un servizio installato o un collegamento remoto.

`operation_id`, `node_id` e `state_id` vengono conservati nello stesso intento.
I byte delle sorgenti e le identità dei file sono verificati; i riferimenti
nativi Windows vengono registrati come stringhe decimali senza arrotondamento.

Una ripetizione corrispondente osserva le fasi già completate:

- conserva database, UUID, helper e catalogo confermati;
- riprende la preparazione senza richiamare indiscriminatamente `jobs.py init`;
- riconcilia la configurazione già applicata senza ripetere i setter;
- conserva i lavori estranei, anche dopo la perdita della conferma;
- segnala un conflitto per stato misto o modificato, senza ripristini impliciti.

Root o catalogo preesistenti senza l'intento originale vengono rifiutati.
Questo comando prepara un'installazione nuova: non è il percorso di
aggiornamento dei tre PC già configurati. Non arresta i loro worker o agenti.

## Preparare un aggiornamento

Per un nodo già installato, apri il nuovo rilascio Core verificato con
l’interprete del proprietario. Usa il pin distribuito con il pacchetto.

```text
python -I -B agent/core_upgrade.py --manifest-sha256 SHA256_DEL_MANIFEST_CORE
```

Il comando mette il rilascio candidato in una cartella privata accanto al
runtime. Verifica prima e dopo l’identità del catalogo, del database e dei
file in uso. Su una copia locale temporanea controlla che lo schema
approvato conservi i dati già presenti, gli UUID e il profilo Ask o Full.
Per i runtime Linux precedenti, riconosce i file del proprietario con
un solo collegamento nella directory privata del runtime, conservandone
i permessi correnti.
La copia viene eliminata al termine. Il report indica i file modificati e
i lavori osservati nello snapshot. L’attivazione del worker rimane una
fase separata.

### Collaudo del passaggio fra worker

Il controllo di manutenzione rifiuta l’attivazione se trova lavori in coda,
claim trattenuti, trasferimenti incompleti o lock di copia in uso. Quando il
runtime è libero, acquisisce quei lock e chiude le scritture sulle tabelle
durevoli nella stessa transazione SQLite. Le osservazioni del worker
continuano durante il passaggio. La riapertura richiede l’identità originale
del database, la conservazione dei dati e un worker con attestazioni fresche.
Se si avvia una nuova generazione, verifica anche il ritiro della precedente.

La suite `test_core_maintenance.py` usa worker isolati. Copre l’attesa per
lavori e trasferimenti, la pubblicazione degli helper e la ripresa dopo
l’avvio fallito di un candidato. La pubblicazione richiede il lock del
worker e una ricevuta di ritiro della sua generazione. Conserva una copia
privata dei file cambiati, applica gli stessi permessi e ripristina le
sostituzioni riconosciute se una pubblicazione si interrompe a metà.
La stessa procedura applica la migrazione additiva del terminale. Confronta
le definizioni SQL della prova con quelle del rilascio verificato e aggiunge
le tabelle e l’indice mancanti nella stessa transazione che chiude
l’ammissione. Verifica le definizioni e le righe già presenti prima di
procedere al drenaggio. In caso di ripristino del worker precedente,
conserva gli oggetti aggiunti vuoti e compatibili. Altre variazioni di
schema richiedono una migrazione registrata.
Su Linux, `agent/core_activation.py` verifica il worker dell’unità
esistente con un pidfd e la corrispondenza fra processo, lock e generazione.
Eseguito senza `--apply`, legge soltanto lo stato e verifica il rilascio.

```text
python -I -B agent/core_activation.py --scope user --release-dir PERCORSO_CORE --manifest-sha256 SHA256_DEL_MANIFEST_CORE
```

`--scope user` usa il servizio utente. `--scope system` usa il servizio
di sistema e verifica l’autorizzazione Polkit del proprietario prima del
passaggio. Il piano riporta il percorso di avvio effettivo. Con `--apply`,
il comando attende l’uscita ordinata, pubblica
gli helper e avvia dalla stessa unità. Se systemd conferma che il
candidato è terminato con un errore, il comando verifica e ripristina
gli helper precedenti. Un avvio dall’esito incerto conserva l’ammissione
chiusa e le ricevute per la riconciliazione.

Per un servizio di sistema gestito tramite sudo, il proprietario può
convalidare la sessione con `sudo -v` e usare `--system-sudo` dalla stessa
console. Il comando resta eseguito come proprietario del worker.
Usa sudo in modalità non interattiva solo per avviare o azzerare lo stato
di errore dell’unità `vincula-core-worker.service`. Il precontrollo
verifica entrambi i permessi prima di chiudere l’ammissione. Si può
usare la stessa opzione con `--recover UUID`, dopo aver riconvalidato
sudo dalla console locale.

`python -B tools/check_systemd_activation.py` collauda successo e
ripristino con unità utente transitorie e database isolati.

Una nuova unità di sistema Linux creata da un pacchetto completo
usa già il selettore del rilascio. Il primo avvio usa il `jobs.py`
del pacchetto verificato. Il percorso al selettore resta stabile per
gli aggiornamenti successivi e l'installazione verifica anche le sue
dipendenze contro il manifest.

Per le unità esistenti che puntano direttamente a un rilascio versionato,
`--render-selector` produce l’anteprima di un override con il solo
`ExecStart`. Impiega il selettore del rilascio verificato e conserva la
versione in esecuzione come riferimento iniziale. Si fornisce il percorso
stabile del candidato già preparato.

```text
python -I -B agent/core_activation.py --scope system --release-dir PERCORSO_CORE --manifest-sha256 SHA256_DEL_MANIFEST_CORE --render-selector
```

Il collegamento iniziale all’unità di sistema richiede i normali diritti
amministrativi systemd. Il selettore gira con l’account del worker. Da quel
momento il riferimento al rilascio è un file privato accanto al database.
L’attivazione lo sostituisce dopo il drenaggio, verifica il manifest al
nuovo avvio e ripristina il riferimento precedente se il candidato fallisce.
I successivi aggiornamenti usano la stessa configurazione systemd. Il
rilascio indicato nell’override deve restare disponibile come riferimento
iniziale e sorgente del selettore.

Su Windows, `--scope task` usa il task esistente `Vincula Agent Worker`.
Collega il worker alla singola istanza di
Utilità di pianificazione, verifica l’identità dei processi e del lock,
e controlla il diritto di avviare il task prima del ritiro ordinato.
Il ripristino
richiede che l’istanza del candidato sia stata osservata e sia terminata
con un errore.

```text
python.exe -I -B agent/core_activation.py --scope task --release-dir PERCORSO_CORE --manifest-sha256 SHA256_DEL_MANIFEST_CORE --probe-protection
```

`--probe-protection` verifica sui soli helper da sostituire che l’account
possa riprodurne i permessi, usando file temporanei vuoti e privati.
`--apply` esegue sempre questo controllo prima di chiudere l’ammissione.
Se il controllo fallisce, il worker continua a operare e la ricevuta
`helper-protection.json` identifica i file bloccati.
`python -B tools/check_task_activation.py` esercita il passaggio e il
ripristino con task e database isolati.

Il precontrollo riporta `task_logon`. Supporta il task interattivo
esistente e i task con accesso in background registrati con password o
S4U. Per i task in background il gestore verifica il SID del proprietario
e la sessione Windows 0 nei token dei processi effettivi. La credenziale
del task viene configurata in Utilità di pianificazione e rimane gestita
da Windows. S4U è adatto a un profilo locale con accesso limitato alla
rete e ai file cifrati. [Modalità di accesso per i task](https://learn.microsoft.com/windows/win32/taskschd/principal-logontype)

`python -B tools/check_task_activation.py --background` usa task S4U
temporanei per provare sostituzione, ripristino e l’esecuzione di un
programma nativo nella sessione 0. Sul Lenovo sono passati entrambi i
casi. L’attivazione ha mantenuto lo stato persistente e riaperto
l’ammissione. Il ripristino ha avviato di nuovo il predecessore e
completato un programma nativo nella stessa sessione 0.

Nel primo tentativo il task nascosto risultava in esecuzione, ma
`GetInstances` restituiva zero istanze. Il gestore ora enumera anche
quelle nascoste e filtra esattamente sul percorso registrato. Le verifiche
del GUID dell’istanza, dei processi e del lock restano parte del passaggio.
[Enumerazione dei task in esecuzione](https://learn.microsoft.com/windows/win32/taskschd/enumerating-tasks-and-displaying-task-information)

La prova usa l’avvio su richiesta e un profilo isolato. Restano
la verifica dell’avvio prima del login e la prova con accesso registrato
tramite password sul nodo operativo.

### Registrare l’avvio su un nuovo nodo Windows

Per un ricevente nuovo, esegui il programma del pacchetto Core approvato
da una console amministrativa dello stesso account Windows che eseguirà
il worker. Il sorgente e l’interprete devono essere protetti dal sistema.
Servono Win32 OpenSSH già installato e `pywin32` nel Python di sistema.

```powershell
python.exe -I -B agent/windows_worker_install.py --profile full --logon s4u --manifest-sha256 SHA256_DEL_MANIFEST_CORE --apply
```

Il comando verifica il pacchetto e la configurazione OpenSSH, prepara il
catalogo locale, avvia il task di sistema e aggiunge il file di chiavi
gestito all’account del worker. Conserva le chiavi OpenSSH esistenti.
L’installazione verifica lo stato del worker prima di pubblicare il
collegamento delle chiavi. Il servizio OpenSSH di Windows carica la
configurazione al successivo avvio.

`--logon s4u` usa il task in background per un ricevente con risorse
locali. Se i lavori devono usare credenziali di rete dell’account o
file cifrati con EFS, usa `--logon password` e immetti la credenziale
una volta nella console. Il comando accetta anche `--profile ask`.
[Modalità di accesso per i task](https://learn.microsoft.com/windows/win32/taskschd/principal-logontype)

Omettendo `--apply` si può verificare il pacchetto e la configurazione
prevista. Per associazione e verifica remota resta il flusso
[Aggiungi nodo](professional-discovery.md#aggiungi-un-nodo-da-desktop).

Il collaudo Windows del commit `836c5b4` ha preparato un profilo Full
vuoto, registrato un task S4U temporaneo e collegato il file di chiavi
a una configurazione Win32 OpenSSH isolata. La ripetizione ha
conservato lo stesso stato e la stessa generazione del worker. Un
programma nativo ha restituito l’identificativo della sessione 0.
La prova ha avviato il task su richiesta e verificato la configurazione
con il parser di Win32 OpenSSH. La verifica del listener sul PC fisico
e dell’avvio a freddo resta distinta.
[CI Windows 3.10 e 3.14](https://github.com/Daniele-Cangi/Vincula/actions/runs/47434391273)

### Registrare l’avvio di un nodo Windows già preparato

Per un nodo già preparato con `local_setup.py`, apri una console
Windows con l’account del proprietario. Il pacchetto Core fornisce
`windows_worker_install.py`.

```text
python.exe -I -B agent/windows_worker_install.py --manifest-sha256 SHA256_DEL_MANIFEST_CORE --apply
```

Il comando verifica il manifest e i file installati, registra il task
`Vincula Agent Worker` con trigger all’avvio e lo avvia subito. Windows
conserva la credenziale del task. Il proprietario la inserisce nella
console durante la prima registrazione. Il catalogo, il database e il
profilo Ask o Full restano quelli già preparati.

Con `--logon s4u` si può usare il profilo senza password con i limiti
di accesso di Windows. Senza `--apply` il comando mostra il piano e
controlla un’eventuale registrazione esistente. Una seconda esecuzione
riconosce una registrazione corrispondente e verifica il worker.
Sul Lenovo, il collaudo con un profilo privato ha osservato un
`BootTrigger` attivo e un worker pronto dopo l’avvio su richiesta.
Ha conservato lo UUID del database e il profilo Ask. La ripetizione
ha osservato la stessa generazione senza creare un altro task.

### Migrare un worker Windows già operativo

`windows_worker_migration.py` riusa il task interattivo esistente.
Con il solo pin del manifest mostra il passaggio previsto. Per applicarlo
dalla console del proprietario, aggiungi `--apply`.

```text
python.exe -I -B agent/windows_worker_migration.py --manifest-sha256 SHA256_DEL_MANIFEST_CORE --apply
```

Il passaggio chiude l’ammissione quando il nodo è libero, attende il
ritiro del worker e sostituisce la modalità di accesso e il trigger
nello stesso task. Conserva comando, account, autorizzazioni del task,
helper, database e catalogo desktop, incluse le rotte legacy dei peer.
La credenziale Windows viene inserita prima del
drenaggio. `--logon s4u` seleziona il profilo senza password con i
limiti di accesso di Windows.

Il passaggio funziona anche se il task interattivo è già fermo. Core
verifica che il task sia pronto, che il lock del worker sia libero e
che il database sia privo di lavori o trasferimenti incompleti.
Registra il ritiro della vecchia generazione e avvia direttamente il
worker in background.

Il comando stampa l’UUID della migrazione prima del drenaggio. In caso
di interruzione, `--recover UUID` rilegge le ricevute e i processi
effettivi. Può confermare il worker già partito oppure ripristinare il
task interattivo quando l’unità è ferma. Per una migrazione partita da un
task fermo, il recupero può avviare il task di avvio già registrato
oppure ripristinare il task interattivo nello stato fermo.
Core verifica la generazione e lo stato selezionati prima di riaprire
l’ammissione. Un nuovo avvio del PC serve per qualificare il trigger
prima del login.

La [prova nativa su Windows](https://github.com/Daniele-Cangi/Vincula/actions/runs/47374453664)
ha completato la migrazione su Python 3.10 e 3.14. Una seconda prova
ha interrotto l’applicazione dopo il salvataggio del task di avvio e
prima dell’avvio del worker. Il recupero ha ripristinato il task
interattivo, riavviato il worker e riaperto l’ammissione. Entrambi i
casi hanno conservato lo UUID del database e il profilo Ask. Il gestore
riconosce i valori predefiniti e l’ordine dei campi XML usati da Windows
e verifica separatamente le autorizzazioni del task.
[Schema XML di Utilità di pianificazione](https://learn.microsoft.com/en-us/windows/win32/taskschd/task-scheduler-schema)

### Riprendere un’attivazione interrotta

L’attivazione registra un UUID nella directory privata
`Vincula-Candidates/core-upgrades/activation-UUID`, accanto alla
directory del worker. Dallo stesso account si può riprendere
l’operazione usando il gestore nativo originale.

```text
python -I -B agent/core_activation.py --scope system --recover UUID
```

Il recupero riapre l’ammissione quando l’identità del worker e i file
corrispondono alla fase registrata. Se la procedura si è fermata prima
del drenaggio, conserva il worker originale. Se il candidato o il
predecessore ripristinato è già attivo, verifica la sua generazione e
completa la ricevuta. Quando il ritiro è confermato e l’avvio del
candidato deve ancora iniziare o è terminato con un errore confermato,
ripristina gli helper già sostituiti e il riferimento al rilascio
precedente. Prima di ogni sostituzione
registra l’identità del file di ripristino, così un’altra sessione può
riprendere anche un rollback interrotto. L’avvio del predecessore usa i
diritti del gestore già previsti. Un file estraneo alle ricevute
o un avvio di esito incerto mantiene chiusa l’ammissione.

Le prove native interrompono il processo che applica l’aggiornamento
e avviano un secondo processo sullo stesso UUID. Verificano la
conservazione del database e la ripetibilità del recupero.

## Dal runtime preparato al nodo utilizzabile

Il passo successivo dell'installatore dovrà comporre il
[servizio Linux](core-service.md), l'eventuale
[identità del controller](controller-identity.md) e le
[connessioni del catalogo](node-enrollment.md), poi verificare un lavoro reale.
Un nodo solo ricevente non necessita di un'identità SSH in uscita.

Il [bridge Discovery](discovery-core-bridge.md) osserva associazioni e
collegamenti: non installa questo runtime né deduce credenziali o endpoint
dalla sola presenza. Discovery e Mobile non vengono modificati.
L'installazione pubblica del worker Windows senza login e l'onboarding
completo rimangono nel [piano multinodo](piano-infrastruttura-multinodo.md).
