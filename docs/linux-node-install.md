# Preparare e installare un nuovo ricevente Linux

`agent/linux_install.py` compone la preparazione locale e l'installer systemd
esistenti. Non introduce un orchestratore, una sandbox o un catalogo di programmi.
Il proprietario sceglie una volta `ask` oppure `full`; entrambi abilitano
l'esecuzione generale entro i privilegi del suo account. Ask conserva
l'approvazione esatta dei singoli lavori, Full li preautorizza.

La composizione ha due fasi pubbliche: `prepare` come proprietario, `install`
con autorizzazione amministrativa locale. Il
[pacchetto Debian](core-debian-package.md#uso-dopo-linstallazione-autorizzata-del-pacchetto)
presenta entrambe con `vincula-core provision` e una sola elevazione
tramite il `sudo` del sistema.

## Preparazione del rilascio

Servono Linux con systemd, un account locale e il suo interprete Python
compatibile. L'installer non crea account, ambienti Python o dipendenze.
Il ricevente puro non richiede chiavi SSH in uscita, Codex, Desktop o login grafico.

Il manifest `_release-manifest.json` deve contenere `source_commit` completo
e una mappa `files` con SHA256 di tutti i payload da copiare, inclusi i 27 helper
e i moduli del setup locale. Si può produrre il rilascio con il
[builder pubblico](core-release-builder.md). I file non elencati non vengono
copiati; percorsi non canonici, link, reparse point e payload diversi dal pin
vengono rifiutati prima della preparazione locale.

Il pin `--manifest-sha256` è SHA256 dei byte originali del manifest, approvato
indipendentemente dall'operatore. La fase di copia riverifica manifest e payload
nello staging privato, poi pubblica la directory finale senza sostituzione.
Il setup locale parte soltanto da questo percorso definitivo.

Il servizio storico usa un secondo digest: SHA256 dei byte UTF-8 di
`json.dumps(manifest, indent=2)`, senza newline. La composizione conserva entrambi
i pin, derivati dal medesimo manifest verificato. Non riscrive il manifest
approvato. Con il builder canonico i due valori coincidono; altri manifest
compatibili possono avere valori differenti.

## Fase del proprietario

Dall'account che eseguirà il worker, con segnaposto verificati localmente:

```sh
python3 -I -B agent/linux_install.py prepare \
  --release-dir /percorso/rilascio --manifest-sha256 DIGEST_RAW_APPROVATO \
  --profile full
```

Il comando deriva dal contesto locale home, interprete e PATH. `--python` e
`--worker-path` sono override dell'operatore; il PATH deve avere solo componenti
assolute valide. Non erediterà successivamente il PATH di root.

Lo stato composto risiede in `~/.local/share/vincula-install`; release e intento
sono privati dell'account. Database e helper usano
`~/.local/share/vincula-jobs`, il catalogo `~/.config/vincula/nodes.json`.
Questi percorsi corrispondono al ricevente Linux esistente; questa composizione
non importa cataloghi Desktop né sceglie implicitamente percorsi tramite XDG o
`VINCULA_NODE_REGISTRY`.

Un runtime, catalogo o servizio preesistente senza l'intento originale viene
rifiutato. Una ripetizione corrispondente conserva release, helper e UUID.
Dopo la conferma locale osserva identità, policy e byte degli helper senza
richiamare i setter del setup: alias D8 aggiunti al catalogo e lavori estranei
attivi non vengono rimossi o fermati. Dati misti, helper modificati o identità
di runtime sostituite producono un conflitto, senza ripristino implicito.

Se si perde la conferma tra il successo del setup locale e la ricevuta della
composizione, la ripresa verifica i documenti originali del figlio: intento,
ricevuta con identità fisiche e piano del proprietario. Confronta sorgenti,
percorsi, UUID, helper e l'intero postimage dei permessi in sola lettura. Un
target completo già osservato ricostruisce la conferma senza setter, anche con
alias D8 e lavori estranei attivi. L'esatto preimage ancora incompleto resta
soggetto al CAS originale e richiede il catalogo originale; uno stato misto
o appartenente a un altro setup viene rifiutato.

## Fase amministrativa

L'entrypoint amministrativo e i suoi moduli devono essere già installati in un
percorso OS root-owned, con antenati e cache protetti dalla scrittura altrui.
**Non eseguire il checkout utente come root.** Il controllo `trusted_operator`
è una precondizione aggiuntiva, non rende sicura l'esecuzione iniziale di codice
non fidato. Il packaging di questo launcher OS resta un requisito separato;
questa modifica non fornisce un nuovo bootstrap privilegiato.

Dal launcher OS fidato, dopo l'autorizzazione amministrativa locale:

```sh
sudo /usr/bin/python3 -I -B /percorso/OS/protetto/agent/linux_install.py install \
  --owner nomeutente --manifest-sha256 DIGEST_RAW_APPROVATO --profile full
```

Usare lo stesso profilo e pin della preparazione. L'API rifiuta discrepanze,
riverifica release, helper e identità originali, poi chiama
`core_service.Installer.install()` con quell'account e PATH.
Non importa o esegue i moduli della release utente nel processo root.
Il worker viene eseguito dal servizio con l'account scelto.

Il [servizio Linux](core-service.md) conserva i propri controlli e ricevute:
unità, lock, stato attivo, attestazioni, backup e rollback degli effetti posseduti.
In caso di errore il risultato include il resoconto originale del servizio.
Una ripetizione non cambia gli UUID della preparazione. Configurazioni OS
parziali, stato incerto o nuovi lavori possono richiedere verifica locale:
questo comando non è un updater e non forza lo stop di altre attività.

## Discovery e disponibilità remota

`--discovery-node-id`, facoltativo per il caller dell'installatore, è solo
correlazione. Resta distinto dagli UUID Core, stato e operazione; non autentica
un'associazione né pubblica automaticamente l'alias D8. L'installer non accetta
un JSON dichiarato receipt come prova di autorizzazione Discovery. Il caller
autenticato usa le [API pubbliche Professional](professional-discovery.md).

Le risposte distinguono `prepared`, `service_installed` e `worker_ready`.
`ssh_ready`, `execution_verified`, `headless_verified` e `ready` restano `false`:
la composizione non configura SSH, firewall, chiavi autorizzate o endpoint,
non esegue un lavoro di qualificazione e non riavvia il computer.
Un indirizzo di presenza Discovery non viene usato come endpoint SSH.

Per rendere il nodo utilizzabile da un agente su un'altra macchina serve ancora
il bootstrap Core autenticato: scambio di identità Core, endpoint e chiave host,
autorizzazione del pubblico del controller e registrazione della rotta.
Solo dopo si verifica un lavoro reale, log e codice di uscita. L'eventuale
[identità controller](controller-identity.md) serve ai nodi che iniziano
connessioni, non è un prerequisito del solo ricevente.

## Verifiche

`agent/test_linux_install.py` prepara copie reali e runtime temporanei,
verifica perdita di conferma/ripresa, pin diversi, copie alterate, rifiuto di
installazioni estranee e conservazione di alias/lavori attivi. Esegue worker
reali privati in Full e Ask con programmi non registrati, verificando log ed
exit code. Il confine systemd usa una factory simulata insieme alle verifiche
reali di manifest/helper e al formatter dell'installer esistente. Nessun test
installa unità, modifica SSH o tocca i runtime dei PC collegati.
