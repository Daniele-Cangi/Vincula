# Piano Vincula per nodi agenti e desktop

L’evoluzione di Vincula usa su ciascun host lo stesso catalogo locale per agenti, lavori distribuiti e desktop condiviso. L’aggiunta di un computer deve registrare la sua identità, verificare le connessioni e abilitare le funzioni scelte dall’operatore. Gli indirizzi di rete e il sistema operativo sono proprietà del nodo. L’UUID identifica il computer in tutti i componenti.

Il piano parte da `main` dopo la PR #8, commit `b470517`. I collaudi su ASUS Ubuntu, Lenovo Windows e Kali X260 hanno verificato inventario, lavori, trasferimenti e perdita della rete di Kali. La verifica del crash del worker richiede una prova distinta. Le valutazioni del testo allegato vengono confrontate con riproduzioni e misure prima di scegliere la soluzione.

## Obiettivo Professional

L'aggiornamento del mandato del 29 novembre mette al primo posto professionisti,
piccoli team e software house. Il percorso di Vincula Professional è **Installa
→ Rileva → Associa → Utilizza**. Durante l’associazione il proprietario conferma
l’identità del controller e concede l’accesso Full in un unico passaggio. Full
permette l’esecuzione nativa con i permessi OS dell’account del worker.

L'ordine di lavoro è:

1. Completare la configurazione automatica dei nuovi nodi.
2. Integrare il Core con Vincula Discovery attraverso un contratto adattabile,
   consultando Discovery in sola lettura.
3. Rendere disponibili agli agenti autorizzati i nodi associati e pronti, senza
   riavviare o riconfigurare ogni client MCP.
4. Eliminare la configurazione manuale ripetitiva di connessioni, credenziali,
   runtime e capacità.
5. Aggiungere terminali PTY/ConPTY alla già disponibile esecuzione nativa.
6. Completare l'avvio e l'uso indipendenti dal login.
7. Consolidare aggiornamenti, trasferimenti e calcolo distribuito sulla base
   delle misure e dei collaudi reali.

I flussi di configurazione generici conservano Ask e Full. Professional usa
le API generiche per eseguire programmi nativi già disponibili sul nodo.
Una skill dedicata guiderà il comportamento degli agenti. Il provisioning riusa
registro, SSH, identità gestite, worker e gestori di servizi OS.

Il [contratto Professional v1 di Discovery](https://github.com/NOEMETRA/Vincula-Discovery/blob/077db32c900fe751f9d9858b726808a6c3f8bc0c/docs/professional-core-contract-v1.md)
pubblica l’identità associata e la presenza. L’endpoint di presenza ha
`usable_for_execution: false`. Il [bridge Discovery](discovery-core-bridge.md)
e l’[ingresso Core su SSH](core-json-ingress.md) legano l’identità associata
alla rotta SSH verificata e all’identità persistente del worker. Dopo
«Associa con accesso Full», Vincula deve gestire internamente il grant di provisioning, configurare
SSH, attivare il worker e verificarne l’identità, il profilo e la disponibilità.
Gli agenti già configurati vedono il nodo come utilizzabile dopo queste
verifiche. Se una fase fallisce, l’operatore vede quale fase riprovare e
l’operazione riprende dalla stessa associazione finché il consenso è valido.

## Lavoro ancora aperto

Il criterio di accettazione parte da un quarto computer appena installato.
Il proprietario conferma una volta l’identità e l’accesso Full. Da una
sessione MCP già aperta, un agente trova il nodo e completa un lavoro nativo
con log e codice di uscita. Il collaudo ripete la prova dopo una
disconnessione, un cambio d’indirizzo e un avvio senza login grafico.
La qualifica inizia con un nodo isolato e si ripete su un nuovo PC quando
disponibile. Discovery e Mobile sono consultati in sola lettura. I collaudi
sui servizi attivi rispettano i lavori in corso e gli eventuali riavvii
si concordano con l’operatore.

Il [collaudo del 12 dicembre su VM](professional-discovery.md#installazione-da-main-e-riavvio-del-quarto-nodo-virtuale)
ha verificato l’installazione da main, l’associazione Full da due sessioni
MCP già aperte e il recupero del risultato dopo il riavvio senza login.

Il [collaudo dei profili MCP allineati](collaudo-rollout-core.md#profili-mcp-allineati-il-12-dicembre-2026)
ha verificato 50 strumenti su Ubuntu, Windows e Kali, nove esecuzioni
native e 27 riletture dei risultati. Le PR #52 e #53 avevano introdotto
l’ingresso JSON dedicato e il [pacchetto con Discovery e Mobile](professional-mobile-package.md).

| Priorità | Lavoro e criterio di completamento |
| --- | --- |
| 1. Associazione Professional | Gli installer Linux e [Windows](professional-discovery.md#predisposizione-openssh-su-windows) collegano il file di chiavi gestito preservando le configurazioni esistenti compatibili. Un ticket collega D9 allo scambio autenticato di chiave e invito Core. Un ricevente già installato conserva UUID, registro, database e worker. Nel collaudo Linux una sessione MCP già aperta vede il quarto nodo ed esegue un lavoro Full. **Aggiungi nodo** [genera e importa il ticket su Windows e Ubuntu](professional-discovery.md#aggiungi-un-nodo-da-desktop). La [revoca Professional](professional-discovery.md#revoca-dallorigine-core) blocca le nuove richieste, ritira la chiave dal ricevente e ritenta la consegna dal server MCP. Restano il rollout, l’attivazione dei listener già avviati e il recupero dopo riavvio o cambio IP. |
| 2. Operatività senza login | Completare il servizio di sistema Ubuntu, il worker e l’identità di servizio Windows. Qualificare ricezione e partenze delle connessioni dopo boot e sblocco del disco, senza login grafico. Kali è già stato collaudato come destinatario. |
| 3. Terminali nativi | Il PTY è attivo su Ubuntu e ConPTY è attivo sul Lenovo. Il candidato ha completato le sei rotte fisiche e ripreso lo stesso lavoro sul Lenovo da due origini. Le prove locali coprono Ask, Full e stop. Restano l’attivazione del worker su Kali e la qualifica da tutte le sessioni installate. [API e collaudo](native-process-mcp.md#native-terminals). |
| 4. Trasferimenti e aggiornamenti | I trasferimenti ordinari e quelli dei dataset grandi usano il canale Core sulle rotte associate. Su Wi-Fi sono verificati i trasferimenti ordinari in entrambe le direzioni fra Ubuntu e Kali, la ripresa oltre 64 MiB e la pubblicazione autonoma dopo la chiusura del client MCP. Il collaudo Windows in sessione 0 verifica l’aggiornamento dei comandi SSH gestiti e il rollback. Con worker Linux isolati è verificato il recupero prima dell’avvio e la verifica di un blocco assente. Su Ubuntu e Kali è verificata la ripresa dopo la scrittura di un blocco e dopo l’accodamento del commit, anche con la risposta mancante nel registro del controller. Restano il collaudo fisico del nuovo ingresso sul Lenovo, la riconciliazione delle altre chiamate incerte e il rollout. [Trasferimenti ordinari](core-json-ingress.md#binary-file-transfers) · [Ripresa dei blocchi](core-copy-runtime.md#ripresa-di-un-blocco-senza-risposta-su-wi-fi) · [Ripresa della pubblicazione](core-copy-runtime.md#ripresa-della-pubblicazione-su-wi-fi). |
| 5. Calcolo distribuito | L’anteprima usa risorse correnti e campioni di copia e fissa lo stato dei destinatari per l’invio. Sulla triade ha scelto Ubuntu con i dati da copiare e il Lenovo con i dati già presenti. Tre prove con due worker isolati hanno verificato il flusso di scelta, copia e verifica del risultato via MCP. Resta il confronto con il parallelo locale su carichi rappresentativi e sui tre PC. [Anteprima e collaudo](resource-scheduling.md#collaudo-end-to-end-della-scelta). |
| 6. Desktop e rilascio | Verificare la stabilità prolungata del gruppo Windows–Ubuntu–Kali e i consensi Wayland. Collaudare su un quarto PC reale appena disponibile e completare la distribuzione firmata prevista dal pacchetto Mobile. |

### Continuità del collegamento tramite un nodo associato

Quando una rotta diretta diventa indisponibile, Vincula deve provare prima
gli altri endpoint autorizzati del destinatario. Se nessuno risponde,
può usare un solo intermediario abilitato dall'operatore per quel
destinatario. Fra più intermediari autorizzati, il controller prova quelli
raggiungibili in ordine di preferenza configurato. La UI e MCP mostrano il
destinatario e, quando usato, il nome del nodo intermedio.

Il primo incremento riguarda il canale di controllo SSH. Il client
autentica l'intermediario e il destinatario con i rispettivi pin host.
L'intermediario può inoltrare solo verso l'endpoint SSH autorizzato e non
accetta sessioni shell. Il destinatario verifica la chiave dell'origine e
applica la propria policy Ask o Full. Se la chiave host cambia o
l'autorizzazione viene negata, l'operazione si ferma e segnala il problema.
[OpenSSH ProxyJump](https://man.openbsd.org/ssh_config#ProxyJump) ·
[OpenSSH PermitOpen](https://man.openbsd.org/sshd_config#PermitOpen) ·
[OpenSSH MaxSessions](https://man.openbsd.org/sshd_config#MaxSessions)

In caso di risposta persa durante un invio, il controller verifica lo
stato sul destinatario con l'UUID originale prima di decidere se ritentare.
Quando una rotta diretta torna disponibile, le nuove operazioni la
preferiscono. Una sessione attiva conserva il proprio percorso fino a un
errore o alla chiusura. Mouse, tastiera e appunti dipendono anche dal
canale dati Deskflow, che richiede un collaudo distinto.

Il [precontrollo OpenSSH](../tools/check_single_hop_ssh.py) usa due listener
isolati sulla sola interfaccia di loopback e chiavi temporanee. Verifica
l'accesso diretto e tramite intermediario, il rifiuto della shell e di
una porta non autorizzata sull'intermediario e il rifiuto di pin host
errati su entrambi i nodi. Sul TUF la prova è passata con il server OpenSSH
già disponibile nel pacchetto Linux Dock. La stessa prova esercita
il trasporto Core configurato con una rotta diretta indisponibile.

Il primo incremento del Core accetta `ssh.relay` nel catalogo locale di
una rotta con `core_state_id`. La configurazione è facoltativa e usa un
intermediario per destinatario. `node_id` identifica un altro nodo remoto
registrato. `ssh` descrive il login dedicato verso l'intermediario,
con la propria chiave e il proprio file delle chiavi host. `target`
contiene l'IPv4 e la porta SSH del destinatario come visti
dall'intermediario. Gli indirizzi di questo incremento sono IPv4.

Il trasporto seleziona la rotta prima di inviare la richiesta Core, con
un breve controllo TCP della rotta primaria e dell'alternativa diretta.
L'autenticazione SSH avviene sulla rotta selezionata. Dopo l'invio il
trasporto restituisce l'esito dell'unico tentativo al chiamante.
`get_node_status` e `list_nodes` espongono `connection_path` dopo che il
Core destinatario ha confermato la propria identità. Il campo distingue
rotta diretta, alternativa e intermediario. In quest'ultimo caso
riporta l'UUID del nodo intermedio, risolvibile nello stesso catalogo.
Il [preparatore del listener](ssh-relay-listener.md) genera la
configurazione minima per Linux e la verifica con OpenSSH. La gestione di
più candidati, l'attivazione come servizio, l'indicazione del percorso
nella GUI e i percorsi Desktop e dei trasferimenti che avviano OpenSSH
separatamente richiedono ulteriori prove e integrazioni.

Per qualificare la migrazione sui tre PC, verificare prima le rotte
dirette in LAN. Rendere poi indisponibile una sola tratta concordata e
verificare che un'origine raggiunga il destinatario tramite il terzo PC
usando lo stesso UUID e la stessa policy. Ripristinare la tratta e
verificare il ritorno automatico alla rotta diretta per il lavoro
successivo. Il passaggio dei tre PC alla LAN si concorda con
l'operatore dopo la preparazione dei candidati.

### Vincula Monitor

Il primo checkpoint aggiunge «Monitoraggio» in WinForms sul Lenovo. Raccoglie
CPU, RAM, stato del worker, stato dei job e prenotazioni dal Core esistente.
Prometheus resta opzionale e confinato al Lenovo. La raccolta storica usa un
processo separato e lascia inalterati frequenza di campionamento, ammissione e
politiche dello scheduler.

Il flusso completo comprende Panoramica infrastruttura, CPU e memoria,
GPU e acceleratori, Archiviazione e rete, Calcolo distribuito, Dettaglio nodo
e Storico prestazioni. Gli incrementi successivi aggiungono misure di
trasferimento, coordinamento, dispositivi e acceleratori in base alle capacità
effettivamente disponibili. La telemetria storica alimenterà lo studio di
Adaptive Compute. Gli asset della dashboard sono riutilizzabili in Linux.

Il checkpoint va verificato sui tre PC fisici con un lavoro reale, storico
consultabile, assenza e ritorno di un nodo, arresto separato di Prometheus e
misura dell'impatto su CPU, RAM, disco e rete. Il collaudo del gruppo desktop
dopo il cambio Wi-Fi resta una tappa aperta indipendente.
[Monitor Windows](vincula-monitor.md).

### Aggiornamento del Core al 4 dicembre 2026

#### Verifica dei client MCP e dell’assegnazione

Il candidato `a551124` ha esposto 46 strumenti da due server MCP
temporanei su Ubuntu e Kali. Entrambi hanno letto risorse recenti di
Ubuntu e Kali. La sessione di prova su Kali ha raggiunto anche il Lenovo
tramite il suo indirizzo Wi-Fi registrato. Nello stesso collaudo la
rotta Ethernet del Lenovo dal catalogo Ubuntu era irraggiungibile.
Le prove hanno usato copie dei cataloghi e i worker operativi, senza
aggiornare le installazioni o riavviare servizi.

L’anteprima ha scelto il nodo che disponeva già dei dati: prima Kali,
poi Ubuntu, invertendo su quale nodo simulare la copia di 64 MiB a
1 MiB/s. Da Kali l’anteprima ha incluso tutti e tre i nodi e ha scelto
il Lenovo quando entrambi i candidati Linux richiedevano la copia.
I tempi di copia erano campioni sintetici.

Da Ubuntu lo stesso candidato ha inviato un piano di due processi
Python brevi, uno su Ubuntu e uno su Kali. Entrambi hanno restituito
il proprio output e il codice 0. Un altro client su Kali ha recuperato
il piano originale con gli stessi UUID dei due lavori, output, codici
di uscita e SHA-256 del manifest `1d3a422880c87ecac77ca3c891f592da57fb262cddfda8e6ad6d3b3ee1fa92e0`.
È un collaudo di esecuzione e ripresa fra due origini. Il confronto
prestazionale resta quello del benchmark a tre nodi.

Una suite di 91 test per nodo ha esercitato lo stesso artefatto
su Ubuntu e Kali, con worker e database temporanei. Copre i frame Core,
le policy Ask e Full, il recupero dei piani e il trasferimento a blocchi.
[Collaudo nativo Windows](core-json-ingress.md#binary-file-transfers).

#### Precontrollo degli aggiornamenti sui tre PC

Il candidato `747ba28` è stato preparato sui tre profili operativi.
La prova su copia privata del database di Ubuntu non ha richiesto aggiunte
allo schema. Su Kali ha aggiunto le due tabelle e l’indice delle sessioni
terminale. Dal Wi-Fi di Kali è stato possibile preparare anche il Lenovo
tramite OpenSSH in sessione Windows 0, con SHA-256 verificato e senza
aggiunte allo schema. Il precontrollo consente l’attivazione sull’unità
utente di Ubuntu e sul task interattivo esistente del Lenovo. Su Kali, il
servizio di sistema usa ancora il riferimento al rilascio precedente e
serve l’autorizzazione locale al cambio del selettore e all’avvio. I tre
worker operativi hanno continuato a servire le generazioni originali.
[Procedura di attivazione](local-core-setup.md#collaudo-del-passaggio-fra-worker).
[Matrice funzionale Windows e Linux](https://github.com/Daniele-Cangi/Vincula/actions/runs/47391611247).

Anche il candidato `03b5224`, che riusa il catalogo locale del ricevente
associato per il binding della copia autonoma, è pronto sui tre PC. La
prova dello schema ha confermato le aggiunte su Kali e l’assenza di
aggiunte su Ubuntu e Lenovo. Il Lenovo ha completato la preparazione in
sessione 0 attraverso il collegamento Wi-Fi da Kali.

#### Attivazione su Ubuntu e verifica dei profili MCP

Su Ubuntu, la revisione `03b5224` ha superato il controllo dei permessi
degli helper ed è stata attivata dall’unità utente. Il nuovo worker
ha mantenuto lo stato del database e ha riaperto l’ammissione. Una nuova
sessione MCP ha avviato un programma nativo, osservato il suo output
una sola volta e letto il codice di uscita di prova `7`.
Una sessione su Kali ha recuperato lo stesso UUID e lo stesso esito
dal worker aggiornato, senza duplicare l’esecuzione.

I profili MCP salvati sui tre PC puntano al candidato e le nuove
sessioni espongono 46 strumenti. La modifica ha riguardato il solo
argomento che seleziona l’entrypoint di Vincula, con ricevuta e copia
di ripristino. Le sessioni già aperte possono ricaricare il proprio
server a parte. Da Kali sono raggiungibili tutti e tre i nodi.
Da Ubuntu e dal Lenovo, il collegamento diretto fra i due PC resta
irraggiungibile. Sul Lenovo Windows conserva `192.168.77.2/24` per
`Ethernet 4`, che al momento non compare fra gli adattatori rilevati.
L’accesso al Lenovo via SSH da Kali ha consentito il cambio del profilo
e il collaudo senza avviare finestre sul desktop.

Il rilascio candidato è stato preparato sui tre PC. Il collaudo ha letto lo
stato MCP nelle nove combinazioni origine–destinazione. La prova
[di attivazione](local-core-setup.md#collaudo-del-passaggio-fra-worker)
ha verificato passaggio al candidato e ripristino su unità systemd isolate
in Ubuntu e su task isolati nel Lenovo. In entrambi i casi il database
mantiene la propria identità e il nuovo worker riapre l’ammissione.

Il precontrollo del Lenovo ha rilevato cinque helper di proprietà del
gruppo Administrators. Il token corrente può leggerli, ma Windows gli
nega la ricreazione dei descrittori esistenti (errore 1307) e l’avvio
su richiesta del task di produzione.
Il task Windows verificato richiede ancora una sessione interattiva.

Su Kali, il rilascio `437f828` ha superato sei casi nativi in unità utente
isolate. La suite ha verificato il passaggio a un rilascio versionato,
il ripristino sia del riferimento iniziale sia di un rilascio già
selezionato, e la validazione della sintassi dell’override systemd.
Il precontrollo del servizio di sistema ha preparato il candidato e
l’anteprima del suo `ExecStart`, senza intervenire sul worker attivo.
Sul servizio reale restano da collegare il selettore e autorizzare l’avvio
su richiesta. [Procedura e collaudo riproducibile](local-core-setup.md#collaudo-del-passaggio-fra-worker).

Il commit `69f80bd` ha superato 15 casi nativi in unità isolate su
Ubuntu e altrettanti su Kali. Le prove con arresto del processo hanno
coperto la sostituzione a metà degli helper, il cambio del riferimento
al rilascio, l’interruzione del rollback e il rollback di un candidato
il cui avvio è fallito. Il recupero conserva identità del database,
permessi degli helper e rilascio precedente prima di riaprire
l’ammissione. [Comando di recupero](local-core-setup.md#riprendere-unattivazione-interrotta).

Il rilascio `ced9943` ha provato la migrazione del PTY su copie dei
database live di Ubuntu e Kali, preservando 55 tabelle già presenti.
La suite nativa su Kali ha superato 18 casi, compresi attivazione,
rollback e recupero dopo il commit con lo schema additivo. Ubuntu ha
applicato la migrazione al proprio worker, mantenendo lo UUID di stato
e la policy Full. Il client MCP aggiornato ha aperto il terminale su
Ubuntu. Kali ha ripreso lo stesso lavoro tramite l’ingresso SSH
a frame, ha impostato 43 righe e 107 colonne, ha inviato input e
ha letto il codice di uscita 31. Un nuovo client Ubuntu ha riletto
lo stesso risultato. Il server configurato per le nuove sessioni
Codex su Ubuntu ha risposto a `get_terminal_support` e
`read_terminal` in una sessione Codex indipendente. Su Kali
l’applicazione al servizio di sistema
richiede ancora la configurazione e i permessi indicati dal precontrollo.

ConPTY usa il supervisore Windows esistente per il ciclo di vita del lavoro.
Il [collaudo Windows](https://github.com/Daniele-Cangi/Vincula/actions/runs/47354130158)
ha verificato su Python 3.10 e 3.14 la vera console, l’assenza di
una finestra visibile, lo stderr nello stesso flusso del terminale,
la ripresa via MCP, il ridimensionamento, l’input e il codice di uscita 23.
In Full, lo stop ha terminato anche il processo figlio. I test sono stati
eseguiti su runner Windows temporanei. Il candidato ha poi superato
il collaudo fisico da due origini sul Lenovo e l’attivazione del worker
operativo.

Per le rotte Professional già associate, Core recupera l’indirizzo
dopo la verifica SSH dello stesso nodo e dello stesso database. Una
sessione MCP già aperta ha recuperato il lavoro originale dopo lo
spostamento di un ricevente isolato. Il ricevente installato ora usa il
launcher Discovery dell’utente dopo l’associazione. Restano la verifica
su reti fisiche e la qualifica dell’avvio senza login.
[Collaudo del cambio di indirizzo](professional-discovery.md#ripristino-della-connessione-dopo-un-cambio-di-indirizzo)

### Qualifica fisica del candidato `a151a70`

Il commit `71f0605` tiene il campionamento delle risorse fuori dal ciclo
del worker. La prova blocca deliberatamente il campionamento e verifica
che un lavoro termini e che il segnale di disponibilità avanzi. Sul
predecessore il lavoro della prova non terminava prima del rilascio del
campionamento. Le richieste di risorse continuano a usare misure valide.
La [CI mirata ConPTY](https://github.com/Daniele-Cangi/Vincula/actions/runs/47361487615)
ha superato i test con Python 3.10 e 3.14.

Lo stesso rilascio `71f0605` ha superato i test fisici in profili isolati.
Su Ubuntu e Kali il runtime è stato estratto dal pacchetto Debian. Sul
Lenovo è stato estratto dal pacchetto Core. Ogni prova ha verificato
tutti gli 88 file del manifest, i 45 strumenti MCP, il terminale
della piattaforma e la continuità del worker a campionamento sospeso.

Con `a151a70` tutti e tre i precontrolli hanno riletto i database
operativi e provato la migrazione su copie private. Ogni copia ha
superato il controllo SQLite e conservato l’identità, i dati e la
policy del worker.

| Nodo | Terminale nella prova isolata | Tabelle esistenti conservate | Precontrollo del gestore |
| --- | --- | ---: | --- |
| Ubuntu, Python 3.14.4 | PTY | 57 | Avvio autorizzato per l’unità utente. Schema terminale già presente. |
| Lenovo, Python 3.14.7 | ConPTY | 55 | Avvio autorizzato per il task. Protezione identica nei sei helper da sostituire. |
| Kali, Python 3.14.10 | PTY | 55 | Unità di sistema. Restano il selettore del rilascio e l’autorizzazione per avviarla. |

Su Windows la creazione del file perdeva il flag NTFS di auto-ereditarietà
anche a parità di proprietario, gruppo, voci DACL ed etichetta. Lo staging
ora riapplica la DACL tramite l’handle originale e richiede ancora la
corrispondenza esatta del descrittore. La prova nativa e il controllo sui
sei file del worker Lenovo sono passati. [Ereditarietà degli ACL di Windows](https://learn.microsoft.com/en-us/windows/win32/secauthz/automatic-propagation-of-inheritable-aces)

Su Windows e Kali la migrazione aggiunge due tabelle e un indice per le
sessioni terminale. Le prove hanno usato copie e runtime isolati. Al
termine le tre installazioni operative rispondevano con la generazione
osservata all’inizio.

Il 4 dicembre 2026 Ubuntu e Kali hanno inoltre usato due server MCP
stdio con il candidato `a151a70` per raggiungere lo stesso worker ConPTY
isolato sul Lenovo. Le connessioni hanno usato gli host e le identità SSH
già verificate, via Ethernet da Ubuntu e via Wi-Fi da Kali. Il comando
Core dell’SSH esistente è stato indirizzato all’ingresso a frame della
fixture con uno UUID di stato dedicato. Il collaudo ha usato il profilo Full.

1. Ubuntu ha aperto il terminale a 22 righe e 88 colonne, ha letto 130 byte
   e ha chiuso il client MCP.
2. Kali ha ritrovato lo stesso UUID e la stessa richiesta. Ha portato
   la console a 41 righe e 103 colonne, ha inviato input e ha ritentato
   lo stesso evento. Il worker ha applicato l’input una sola volta e ha
   restituito stdout, stderr e il codice di uscita 23.
3. Un nuovo client Ubuntu ha riletto gli stessi byte dalla posizione 130
   alla posizione 469 e ha confermato il medesimo esito. Lo SHA-256 del
   tratto riletto era `56a8e9fdd6182b8a180a9cc6546fda9b59a9afb62b140b4c602b57de94fd08d5`.

Il processo ha verificato che la console fosse invisibile. Il worker di
prova è terminato con codice 0. I tre worker operativi hanno continuato
a rispondere con le generazioni iniziali.

- SHA-256 del manifest Core `a151a70` `431496dcfd57bf487c9b507a9df084f4d189d4da820b0c293c978614450cbdc0`
- SHA-256 del pacchetto Debian `0.1.0~qaa151a70` `554674681d3370afbea578e7fae2a8e6318166744b29d39ee7c91b859ecc50b1`

#### Terminali tra le tre origini fisiche

I client MCP del candidato sono stati eseguiti sui rispettivi PC. Sul
Lenovo il client è stato avviato tramite SSH senza finestra visibile.
Le rotte hanno usato le credenziali e le impronte host già configurate.
Ubuntu ha servito le prove con il worker operativo. Per i destinatari
Lenovo e Kali il comando Core è stato indirizzato all’ingresso della
fixture con database e UUID di stato dedicati.

| Origine | Destinazione | Esito |
| --- | --- | --- |
| Ubuntu | Lenovo | Apertura ConPTY, lettura iniziale e rilettura dell’esito dopo il rientro. |
| Kali | Lenovo | Ripresa dello stesso lavoro avviato da Ubuntu, input, ridimensionamento e uscita 23. |
| Lenovo | Ubuntu | PTY sul worker operativo via Ethernet, ripresa e uscita 37. |
| Lenovo | Kali | PTY sul candidato via Wi-Fi, ripresa e uscita 37. |
| Ubuntu | Kali | PTY sul candidato via Wi-Fi, ripresa e uscita 37. |
| Kali | Ubuntu | PTY sul worker operativo via Wi-Fi, ripresa e uscita 37. |

Per ciascun PTY il primo client ha letto la console a 23 righe e 91
colonne e si è disconnesso. Un nuovo client ha ritrovato lo stesso UUID
e la stessa richiesta, portato la console a 37 per 105, ritentato lo
stesso evento di input e verificato che venisse applicato una sola volta.
Sono stati verificati stdout, stderr e il codice di uscita. Durante
queste prove i tre worker operativi hanno mantenuto le proprie generazioni.

#### Attivazione operativa sul Lenovo

Il passaggio al candidato `a151a70` ha ritirato ordinatamente il
worker precedente, conservato il database con le 55 tabelle esistenti,
aggiunto due tabelle e un indice e riaperto l’ammissione. Il precontrollo
ha riprodotto i descrittori dei sei helper e lo snapshot mostrava soltanto
lavori conclusi. La configurazione conserva il task interattivo esistente.

Da Ubuntu, una sessione MCP ha usato il normale collegamento SSH per
avviare un terminale ConPTY sulla nuova generazione. Il programma ha
verificato che la finestra fosse invisibile, scritto il proprio esito e
restituito il codice 41. Il file di configurazione di Codex su Windows
ora seleziona il nuovo rilascio, con copia della configurazione precedente.
Un nuovo client ha esposto 45 strumenti e ha raggiunto tutti e tre i nodi.
Ubuntu e Lenovo hanno risposto con il protocollo terminale 3. Il worker
operativo di Kali usa ancora il protocollo precedente.

Su Kali il candidato è pronto e la prova di migrazione ha conservato le
55 tabelle esistenti. Il precontrollo del worker di sistema ha confermato
che i permessi dei sei helper sono riproducibili. L’attivazione attende il
selettore systemd e l’autorizzazione locale ad avviare la singola unità.
- [Procedura di prova e attivazione](local-core-setup.md#collaudo-del-passaggio-fra-worker)

## Stato al 29 novembre 2026

Le sezioni cronologiche successive conservano gli esiti delle singole revisioni;
questa tabella distingue ciò che è disponibile dai requisiti ancora aperti.
La base pubblicata comprende `main` `15e2e424563e`, dopo le PR #40–#42.
Il runtime installato resta la sorgente `6badd906` con 27 helper e client nuovi
da 39 strumenti. La PR #42 contiene il nuovo benchmark; la prima integrazione
Discovery aggiunge un quarantesimo tool al sorgente. Pubblicazione, installazione e codice
dei client già aperti restano osservazioni distinte.

| Componente | Stato verificato | Lavoro ancora necessario |
| --- | --- | --- |
| MCP multinodo ed esecuzione generale | Core a 27 helper installato sui tre PC; client nuovi vedono 39 strumenti. Due piani cambiano input e ripartizione e recuperano gli stessi risultati da Kali e dal vero worker Windows. [Collaudo dei piani](collaudo-piani-nativi-installati.md) | Installare anche le correzioni successive al rollout; il client Windows avviato tramite SSH rimane un limite del relativo harness, distinto dalle prove riuscite nel worker. I terminali PTY/ConPTY restano da implementare |
| Core senza desktop | Ricevente Kali qualificato dopo boot e sblocco disco senza login grafico; identità controller Linux di sistema | Worker Ubuntu ancora unità utente con `Linger=no`; worker Windows interattivo e provider controller Windows headless da completare. Qualificare post-boot ogni ruolo, con riavvio concordato |
| Aggiungi nodo | Catalogo comune, inviti e piano dalle due GUI. La PR #40 aggiunge la [configurazione locale del proprietario](node-owner-access.md), qualificata con 23 test Linux e 23 Windows non elevati | Riunire questi passi nell'installazione e associazione automatica; installare e qualificare il worker senza chiedere comandi o credenziali ripetute. La configurazione delle policy da sola mantiene `ready:false` |
| Desktop su tre PC | [PR #26](https://github.com/Daniele-Cangi/Vincula/pull/26) unita e installata: una sola app Windows coordina Ubuntu—Windows—Kali; input e sei direzioni appunti confermati, successivo aggiornamento accettato dall’operatore | Conservare consensi Wayland e distinzione dal Core; i quattro alert Sonar triagiati restano follow-up |
| Stop del desktop | PR #26: stop durante SFTP, perdita del collegamento desktop Kali e revoca reale del consenso GNOME; il Core continua a eseguire lavori | Mantenere distinzione fra test manuali, osservazioni automatiche e revisioni installate |
| Crash worker e recupero piani | Prove isolate Linux con discendenti; recupero batch/capability da altre origini; CI Windows/Linux | Contenimento forte se viene ucciso anche il guardian; i test isolati non equivalgono a SIGKILL del servizio produttivo |
| Benchmark | [PR #42](https://github.com/Daniele-Cangi/Vincula/pull/42): nove casi e 18 job verificati, input già locali. Mediane seriale 20,127 s, parallelo Ubuntu 10,157 s, distribuito 11,142 s | Il distribuito batte il seriale ma richiede il 9,70% in più del parallelo locale. Conservare separati questo scenario e il vecchio benchmark con trasferimenti; guidare la scelta dei nodi con località e costo reale |
| Scheduler e concorrenza | Scheduler installato e [collaudo delle risorse](collaudo-scheduler-risorse.md); il nuovo benchmark mantiene `max_jobs=1` e confronta anche tre figli nello stesso job locale | Quote cooperative, senza hard cap OS CPU/RAM/GPU. La rotta Wi-Fi Kali è stata ripristinata ma non qualificata dopo un altro cambio rete o boot |
| Dataset grandi | [Sei direzioni completate](collaudo-file-sei-direzioni.md), 67.109.121 byte ciascuna. [Stop dal vero worker Windows e ripresa da Kali](collaudo-stop-windows-ripresa-kali.md) sullo stesso UUID, blocchi verificati riusati e claim rilasciati | Installare la correzione della creazione dei lock Windows: il recupero live ha corretto solo le DACL dei due oggetti esistenti. Il runtime I/O autonomo rimane disabilitato e da qualificare sulle installazioni |

I metadati del controller e il binding dei destinatari hanno collaudi separati,
compresi i [77 metodi nativi per PC dopo la review](collaudi/2026-11-28-copy-endpoint-review-fixes.json).
La loro presenza nel runtime non abilita automaticamente il controller I/O:
opt-in, profilo operativo e qualifica dell'intera copia restano distinti.

Il test GUI con file da 1 GiB non modifica il protocollo MCP dei file. Il recupero
di un piano da un’altra origine non implica l’esecuzione automatica degli effetti
ancora mancanti: i piani batch/capability esistenti restano di lettura. Il nuovo
tipo nativo introduce separatamente un replay esplicito con autorità fissa,
stessi UUID e controlli della cronologia sul destinatario. Qualsiasi riavvio
richiede accordo con l’operatore; nessun riavvio è necessario ai test isolati.

Il 29 novembre la PR #17 è stata chiusa come superata: il ponte SSH desktop
è già incluso e migliorato in main. Non è stato riunito il ramo precedente.
Il prossimo ordine è completare l’integrazione e la compatibilità dei client,
qualificare il rollout dei 27 helper e 39 strumenti, ripetere il benchmark,
collegare l’enrollment a un worker verificato e completare la disponibilità Core
indipendente dal login. I collaudi dei guasti del servizio usano prima unità
isolate, senza fermare altri agenti o worker produttivi.

## Core e Desktop separati

Vincula Core comprende MCP locale, worker sui destinatari, connessioni autenticate e policy locali. Un destinatario che riceve lavori non richiede chiavi SSH in uscita, Codex aperto o una sessione grafica. Le credenziali del controller sono gestite dal runtime e protette dal sistema operativo; l’agente indica operazioni e nodi. In `full`, con esecuzione generale abilitata dal proprietario, può utilizzare argv, interpreti e programmi compatibili entro i permessi dell’account, senza preregistrare ogni comando.

Vincula Desktop aggiunge facoltativamente sessione grafica, condivisione di input e appunti e relativi consensi. La sua disponibilità non determina quella dei lavori Core. Il [servizio ricevente Linux](core-service.md) e il [controller Linux dedicato](controller-identity.md) sono uniti su `main` nelle PR #21 e #22. Il [collaudo headless](collaudo-core-headless.md) verifica un nuovo lavoro del vero Codex Windows su Kali dopo riavvio e sblocco locale del disco, senza login grafico dell’utente, con log ed exit code zero. Ubuntu recupera lo stesso lavoro dopo la chiusura del client. Il [rollout del 26 novembre](collaudo-rollout-core.md) aggiunge il controller Kali e verifica nove esecuzioni dalle tre origini con la release aggiornata, senza agente SSH personale sul client Kali. Il provider Windows headless e l’automazione completa dell’enrollment restano incrementi distinti; queste prove non certificano un boot cifrato completamente automatico.

## Sequenza e risultati verificabili

| Fase | Risultato | Criterio di completamento |
| --- | --- | --- |
| 1 | Sessioni MCP aggiornate | Configurazione dei client sui tre PC, avvio del runtime verificato e uso dei tre UUID da ciascuna origine. Registrare percorso, versione installata e risultati delle chiamate. |
| 2 | Aggiunta di un nodo nel catalogo comune | CLI JSON e due interfacce grafiche usano la stessa validazione e la stessa scrittura atomica. Aggiungere e aggiornare nodi senza cambiare il codice, mantenendo gli alias e le installazioni precedenti. |
| 2b | Esecuzione generale via MCP | Argv, directory, ambiente e input iniziale immutabili, con approvazione della richiesta esatta oppure avvio preautorizzato. Utilizzare nuovi software senza preregistrare ogni invocazione. Distinguere esecuzione non interattiva e terminale PTY. |
| 2c | Core disponibile senza desktop | Worker ricevente avviato dal sistema, autenticazione gestita dal runtime e dall'OS. Dopo il riavvio di Kali senza login grafico, Codex sul Lenovo esegue via MCP un nuovo argv autorizzato e legge log ed exit code. |
| 3 | Mouse tastiera e appunti su più computer | Un principale esplicito, membri identificati per UUID e layout degli schermi. Configurazione Deskflow generata per il gruppo, trasporti SSH e TLS verificati. Collaudo Windows principale con ASUS e Kali, anche durante un trasferimento. |
| 4 | Recupero dopo crash Linux | SIGKILL del worker durante un programma con figli. Arresto dei processi controllati, riavvio del worker, esito riconciliabile e ripetizione dello stesso UUID senza nuovo avvio. |
| 5 | Recupero dei piani da un’altra origine | Manifest durabile con UUID di piano e lavori, recuperabile su un altro computer quando l’origine perde disponibilità. Risultati recuperati e nuove chiamate idempotenti. Coprire lotti e workflow di capacità. |
| 6 | CI funzionale Windows e Linux | Matrice Python minimo supportato e versione dei PC. Suite con deprecazioni fatali e smoke MCP isolato, eseguiti su ogni PR. |
| 7 | Prestazioni misurate sui tre PC | Stesso risultato su singolo nodo e lavoro ripartito. Registrare tempi di preparazione, copie, esecuzione, attesa e ricomposizione, ripetizioni e dispersione. |
| 8 | Scheduler e concorrenza basati sulle risorse | Requisiti del lavoro e capacità del nodo, limiti locali di CPU RAM GPU e numero di lavori. Verificare rispetto delle quote, approvazioni e comportamento quando un nodo diventa indisponibile. |
| 9 | Trasferimenti per dataset grandi | Budget di disco e rete, avanzamento, cancellazione e ripresa. Superare i limiti correnti mediante un protocollo verificabile, con gestione di file parziali e spazio insufficiente. |

Le fasi 2 e 3 condividono schema e interfacce. Il recupero del runtime e la CI possono procedere in parallelo alla progettazione del desktop. Le misure della fase 7 guidano i valori iniziali dello scheduler e le priorità dei trasferimenti.

## Aggiungere un nodo

### Collaudo Professional

1. Preparare un quarto nodo virtuale con identità e stato nuovi. Aprire una
   sessione MCP su un catalogo di prova con tre nodi e mantenerla aperta.
2. Far rilevare il quarto nodo via Discovery e verificare che una macchina
   soltanto rilevata non possa ricevere lavori.
3. Associare con accesso Full una volta e osservare il provisioning fino alla
   disponibilità del worker. Ripetere dopo un’interruzione intermedia e
   verificare che l’UUID del nodo e l’associazione vengano riutilizzati.
4. Dalla stessa sessione MCP e da un’altra origine autorizzata, trovare il
   nodo ed eseguire un programma nativo senza registrarlo. Verificare log,
   codice di uscita e continuità dopo un cambio di indirizzo verificato.
5. Ripetere il flusso su un computer appena installato. Verificare dopo
   l’avvio del sistema che il worker sia disponibile prima del login grafico.

Il collaudo virtuale usa registri, identità e stato indipendenti dalle
installazioni in uso. Per il collaudo integrato va fissata la revisione del
contratto Discovery effettivamente usata.

### Configurazione generica

Il flusso operativo parte da «Aggiungi nodo» nelle app oppure dal comando locale di configurazione per installazioni headless. L’operatore inserisce o importa UUID, nome, famiglia del sistema e coordinate di rete. Il runtime locale verifica i campi e mostra l’identità SSH da confermare mediante un dato ottenuto sul nuovo computer. Le chiavi private rimangono sulla loro origine.

La connessione verificata permette di rilevare sistema, risorse, interprete, programmi e funzioni disponibili. L’operatore sceglie l’accesso agente e le funzioni desktop da abilitare. I prerequisiti mancanti hanno uno stato esplicito e un’azione per completarli. L’interfaccia pubblica lo stato del nodo solo dopo la verifica del relativo servizio.

Il registro mantiene gli UUID e gli alias già usati. Un blocco desktop opzionale riferisce gli stessi UUID e contiene il principale, i membri, la posizione degli schermi e la scelta sugli appunti. Il salvataggio usa lock, revisione attesa e sostituzione atomica. La rimozione di un nodo richiede la risoluzione dei suoi riferimenti nel layout e nei servizi attivi.

Il catalogo condiviso è locale al singolo host. L’aggiunta da Windows non replica automaticamente identità e percorsi SSH negli altri computer. L’enrollment dovrà distribuire i riferimenti pubblici verificati e configurare le rotte di ogni origine autorizzata. Le chiavi private rimangono su chi le usa; il file del registro non va copiato tra host con percorsi locali differenti.

Il [contratto di enrollment](node-enrollment.md) definisce identità, invito pubblico, verifica delle rotte e abilitazione separata delle funzioni.

Le due GUI chiamano un runtime locale Python con richieste e risposte JSON. La GUI Ubuntu può usarne direttamente le funzioni. La GUI Windows usa un processo locale senza comporre comandi shell dai dati dell’utente. Il runtime riusa il registro, la validazione e i trasporti esistenti.

## Esecuzione generale

La shell MCP attuale conserva una cronologia di programmi registrati con argomenti fissi. La scoperta del software non ne autorizza automaticamente l’esecuzione. Un adapter generico installato una volta ha già dimostrato comandi parametrizzati differenti tramite le capability, in `ask` e `full`, senza nuove registrazioni per variante. Rimangono il bootstrap del provider e i limiti dei suoi parametri e risultati.

L’API diretta espone `execute_process` e `read_process` con richiesta immutabile e digest. L’operatore abilita la nuova funzione sul nodo; le installazioni esistenti la mantengono disabilitata, così l’aggiornamento non amplia il precedente consenso a `full`. In `ask` la preview mostra esattamente la richiesta approvata; in `full` l’avvio procede con i permessi dell’account. Non introduce elevazione automatica o un isolamento del filesystem del processo. I grant dei tool file conservano la loro funzione nei workflow strutturati.

La prima versione usa input iniziale seguito da EOF e non dichiara un terminale interattivo. PTY/ConPTY e controllo GUI richiedono backend propri. Il requisito di esecuzione generale precede lo scheduler delle risorse, perché l’agente deve poter preparare invocazioni compatibili sui computer scelti.

## Desktop condiviso

Deskflow fornisce un server sul principale e un client su ciascun altro nodo. Le configurazioni correnti delle app generano una sola coppia `dock-windows` e `dock-ubuntu`. Il generatore nuovo usa nomi derivati dagli UUID e l’intero layout del gruppo. Il principale viene scelto esplicitamente e può essere Windows, Ubuntu o un altro nodo compatibile.

Il controllo resta su SSH; il trasporto desktop viene verificato separatamente. L’inventario della triade propone TLS reciproco diretto, con regole firewall limitate a programma, porta, indirizzi e interfacce autorizzati. Gli inoltri SSH restano un’alternativa da configurare esplicitamente: le chiavi ristrette di Kali non consentono attualmente il forwarding. L’enrollment deve distinguere la connessione MCP dalla disponibilità desktop, verificare le impronte TLS e impedire di dichiarare pronto un collegamento non collaudato. Il [piano di provisioning](desktop-provisioning.md) raccoglie prerequisiti, scelte e prove ancora da eseguire.

Su Wayland l’avvio e le autorizzazioni dipendono dai portali e dalla sessione grafica. Il collaudo deve verificare il consenso sul desktop, lo stop locale da ciascun computer, la disconnessione del principale, il ritorno di mouse e tastiera alla postazione e gli appunti nelle due direzioni. La scelta `ask` o `full` per i lavori agente e il consenso desktop hanno controlli distinti.

## Affidabilità dei lavori e dei piani

La riproduzione isolata ha confermato che SIGKILL di un worker Linux avviato direttamente può lasciare vivi il programma e un figlio. Il servizio systemd contiene già i processi nel proprio cgroup. Il percorso CLI richiede una supervisione equivalente per i gruppi di processi che avvia.

La correzione conserva `unconfirmed` dopo un’interruzione senza ricevuta finale. Il nuovo worker deve attendere la pulizia prima di acquisire il lavoro successivo. I test coprono avvio fallito, uscita normale, stop, crash, riavvio concorrente e ripetizione dello stesso UUID. Il supervisore adotta e pulisce anche discendenti che cambiano sessione. Il contenimento mediante cgroup resta necessario per la garanzia forte se il supervisore stesso riceve SIGKILL, anche quando il worker rimane vivo, o quando i discendenti assumono privilegi diversi.

Per i piani serve un manifest durabile con nodi assegnati, UUID dei lavori e trasferimenti, revisione del formato e digest. La replica deve precedere gli effetti che renderebbe irrecuperabili. Un’origine diversa deve poter ritrovare gli identificativi e leggere gli esiti dai worker. L’adozione di un piano preserva le approvazioni sul destinatario e verifica la compatibilità con piani precedenti e ripetizioni concorrenti.

## Misure e pianificazione delle risorse

Il benchmark distingue tempo totale percepito e tempo di calcolo. Usa un carico CPU suddivisibile e dati sintetici riproducibili, verifica un digest del risultato e confronta il singolo nodo più rapido con la ripartizione sui tre computer. Rileva l’effetto del Wi-Fi, del relay e delle differenze di prestazioni tra i PC. Un carico GPU va aggiunto quando lo stesso algoritmo è effettivamente disponibile sui nodi confrontati.

Lo scheduler userà requisiti dichiarati dal lavoro e capacità rilevate. Carico istantaneo, memoria libera e disponibilità GPU informano l’assegnazione, mentre quote locali e prenotazioni limitano l’esecuzione concorrente. I lavori già approvati mantengono la propria identità durante i cambi di coordinatore.

I trasferimenti legacy hanno un limite di 64 MiB e il relay usa disco temporaneo sull’origine. Il primo incremento per dataset grandi aggiunge quote agli endpoint, spazio libero, checkpoint e verifica finale. Non include ancora un controller durevole o quote persistenti per il relay. La scelta fra relay e collegamento diretto dipenderà dalle rotte autorizzate e dalle misure, con verifiche di integrità per entrambe le modalità.

Il [piano dei dataset grandi](large-file-transfers.md) separa manifest, prenotazioni, copie fuori dalle transazioni, ripresa verificata e pubblicazione finale.

## Stato di avanzamento

Il piano è stato avviato il 22 novembre 2026. Il primo collaudo della fase 1 è stato completato il 22 novembre sulla release `6ac4605`: tre sessioni Codex native hanno eseguito **39 letture MCP riuscite**, tredici da ciascuna origine, con tutti i nodi disponibili e una sola identità locale corretta. Gli audit raccolti dopo tutte le chiamate confermano sei helper corretti, gli stessi worker aggiornati, dati e grant preservati, `ask` e opt-in nativo disabilitato. Il [collaudo delle sessioni](collaudo-sessioni-agenti.md) e il [riepilogo pubblico con hash dei JSONL](collaudi/2026-11-22-mcp-triade.json) distinguono questa prova dalla precedente revisione `b470517`. Codex Windows era stato aggiornato da 0.161 a 0.171. La revisione installata è verificata mediante avvio, hash e ricevute dei processi; il solo stato hardware non la certifica.

Il [benchmark sui tre PC](benchmark-cpu-tre-nodi.md) è completato con dodici casi validi. Il totale mediano distribuito a freddo è 24,637 secondi, contro 20,491 secondi del seriale locale. Il risultato impone di includere località dei dati e costo del coordinamento nella scelta dei nodi. Le modalità `ask` sono conservate e le fixture sono state rimosse.

Le PR #10, #11, #12, #13 e #14 erano già unite nella revisione `6ac4605`. Comprendono CI, stato Windows corretto, catalogo JSON e GUI, supervisione Linux, recupero batch/capability, supervisore desktop autonomo ed esecuzione nativa MCP. Le matrici hosted Windows/Linux con Python 3.10 e 3.14 passano, così come i controlli Sonar. La snapshot di quel collaudo del runtime contava 165 test, con esclusioni specifiche della piattaforma, più due test del benchmark. Il [collaudo dei tre worker isolati](collaudo-recupero-triade.md) verifica anche trasferimenti reali e recupero da Windows e Kali senza nuovi effetti.

La PR #12 contiene il pannello Nodi e l’anteprima del layout nelle due GUI. Il conflitto fra lettura e sostituzione atomica del registro Windows è corretto e verificato con cento round concorrenti e con i token SSH elevato e desktop non elevato. La PR #13 contiene il supervisore desktop autonomo, con prove su Windows e Linux. I rilievi automatici sui percorsi sono risolti mediante pipe private e output fissi; la review indipendente ha verificato anche lo stop durante la preparazione. Il componente non avvia ancora Deskflow e non è integrato nelle app.

La PR #14 aggiunge l’esecuzione generale via MCP. Le richieste grandi hanno rivelato un blocco del ponte stdin PowerShell; il percorso Python nativo passa tre ripetizioni SSH reali per richieste di processo da 180 KiB e journal da 189 KiB, senza cambiare la configurazione SSH. La verifica riguarda Windows OpenSSH con shell predefinita `cmd.exe`; un wrapper PowerShell provato separatamente non supera lo stesso collaudo e non è dichiarato compatibile. La review è conclusa senza rilievi aperti, comprese le ricevute di errore Unicode limitate in byte.

Il [coordinatore desktop](desktop-coordinator.md) e il collegamento al suo IPC autenticato sono uniti su `main` nelle PR #15 e #16. Prepara tutti i nodi prima dei commit, controlla identità e lease, ordina le RPC per nodo e mantiene lo stop circoscritto indipendente. Ventidue test del coordinatore, compresi tre endpoint TCP locali reali, verificano anche token errato, ack perso e nodo offline. I supervisor reali restano `desktop_ready:false`: il trasporto SSH e il backend Deskflow devono ancora essere collegati. Le fixture pronte verificano il contratto, senza certificare un desktop operativo. I cinque rilievi Sonar di manutenzione della PR #15 restano follow-up espliciti; la sostituzione suggerita di `wait_for` richiede di conservare Python 3.10 e il budget totale di attesa e RPC. Il rilievo sulla complessità del Handler della PR #16 è risolto; la sua matrice Windows/Linux e i controlli Sonar passano senza nuovi issue.

La PR #17 contiene il [ponte SSH desktop](https://github.com/Daniele-Cangi/Vincula/pull/17), con ventiquattro test mirati, review indipendente e sei check verdi. La prova Windows reale verifica lo stop e lo stato terminale mentre l’editor tiene il catalogo bloccato, poi la pubblicazione riuscita. Lo stop richiede l’istanza già attestata e non apre il catalogo mutabile. La PR resta in bozza per il collaudo SSH sui tre PC, incluso lo stop esplicito da Windows durante SFTP e una RPC ancora pendente. Le prove sintetiche e la sola presenza del motore non autorizzano `desktop_ready:true`.

Nell’aggiornamento del 22 novembre il runtime operativo e i sei helper sono stati aggiornati sui tre PC alla revisione `6ac4605`, dopo il ritiro dei vecchi processi MCP. Sono stati conservati backup SQLite e configurazioni, controllati i dati preesistenti e riavviati gli stessi worker. Policy `ask` e abilitazione nativa disattivata sono rimaste invariate. Il collaudo nativo è concluso su tutte le origini. Windows è stato verificato anche nel token Medium; su Kali l’inoltro esplicito di tre nomi d’ambiente risolve il bootstrap dell’agente SSH e il daemon esistente espone 23 strumenti senza un ulteriore riavvio.

La PR #19, unita su main, aggiunge i [contratti del backend e il compiler dei profili Deskflow](desktop-backend.md). Sono anteprime in memoria e controlli preliminari: `launchable` e `desktop_ready` restano sempre false. Non includono ancora engine gestito, attestazione dei peer e dei consensi o integrazione nelle GUI.

La PR #20, unita su main `f304b91` e installata sui tre PC, aggiunge il [bootstrap locale delle credenziali SSH](ssh-credentials-bootstrap.md) per le sessioni utente che lo utilizzano. Questo componente rimane separato dal Core headless. Le PR #21 e #22 sono unite su `main` `f463b360`: il ricevente Kali usa il worker di sistema e il controller Ubuntu l’identità dedicata protetta dall’OS. Il primo [collaudo Core](collaudo-core-ricevente.md) conserva le prove iniziali; il successivo [collaudo headless](collaudo-core-headless.md) supera il criterio senza login grafico dopo riavvio autorizzato e sblocco locale del disco. Il programma riporta il cgroup del worker di sistema, mentre le osservazioni OS distinguono il greeter dal login dell’utente. Nuovi riavvii di Kali richiedono l’approvazione dell’operatore.

Le icone Ubuntu e Windows puntano alla release installata, indipendente dal checkout di sviluppo. Prima dell’attivazione Windows è stato corretto e verificato l’accesso in lettura e avvio per l’utente non elevato, conservando il codice non scrivibile. Le finestre già aperte non sono state terminate; l’attivazione delle nuove GUI al successivo avvio e il loro collaudo restano verifiche separate.

Il primo incremento del [flusso «Aggiungi nodo»](node-enrollment.md) implementa export, preview e import di inviti pubblici nelle due GUI e nella CLI locale. L’UUID proviene dal nuovo computer, l’impronta richiede confronto esplicito e le rotte restano proprie dell’origine; il salvataggio è atomico e ripetibile. Il [collaudo degli inviti](collaudo-inviti-nodi.md) copre un quarto UUID sintetico da due origini, Windows nativo e le finestre GTK/WinForms. Non è stato aggiunto un quarto computer reale: il risultato resta `registered`, con SSH, runtime e desktop da verificare.

Il [controller Core Ubuntu](collaudo-core-controller-ubuntu.md) è installato e l’app Codex ricaricata usa il profilo verificato verso tutti e tre i nodi. I destinatari sono ora `full` con esecuzione generale abilitata per scelta esplicita dell’operatore. Il flusso degli inviti conserva i due livelli e non cambia questi permessi. Il collaudo Kali dopo boot senza login grafico è superato per il ruolo ricevente, dopo sblocco locale del disco; il provider controller Kali e quello Windows rimangono da completare e collaudare.

Il successivo incremento **Verifica nodo** aggiunge osservazioni autenticate di SSH, identità persistente, helper su disco e policy, mediante CLI comune e finestre modeless nelle due app. Il [collaudo](collaudo-verifica-nodi.md) distingue il collegamento reale Ubuntu→Windows, i profili locali e le prove GUI isolate; worker e desktop restano non verificati. Il resoconto conserva il precedente tentativo post-boot fallito e il tentativo di checkpoint senza esito certificato. Con il solo wlan0 e la rotta di subnet ripristinata, i successivi controlli autenticati da Ubuntu e Windows passano; dopo il riavvio autorizzato è superato anche il [collaudo Core senza login grafico](collaudo-core-headless.md), dopo sblocco locale del disco. Questa prova separata del worker non cambia gli esiti conservativi della nuova azione di verifica.

Autorizzazione iniziale delle chiavi pubbliche, verifica del runtime effettivamente in esecuzione, migrazione dei cataloghi Core/Desktop, provisioning e attivazione del desktop multinodo con input e appunti sui tre PC restano da completare. Lo scheduler e i trasferimenti per dataset grandi sono incrementi successivi. Ogni incremento viene verificato con test mirati, review e collaudi applicabili prima della pubblicazione.

## Aggiornamento operativo del 26 novembre

Il [collaudo del rollout Core e dei cataloghi](collaudo-rollout-core.md) documenta la release installata sui tre PC, i puntatori aggiornati delle due app e l’uso del catalogo Core anche dal launcher Ubuntu. Il controller Kali usa ora un’identità di servizio dedicata autorizzata su Ubuntu e Windows e un profilo MCP senza bootstrap grafico. Nove esecuzioni dalle tre origini verificano log e codice di uscita; le limitazioni del primo tentativo SSH Windows, del test senza nuovo boot e delle GUI rimaste aperte sono conservate nel resoconto. Le indicazioni precedenti sul controller Kali e sulla migrazione dei cataloghi descrivono lo stato prima di questo rollout. Restano da completare l’autorizzazione iniziale automatizzata di nuovi nodi, il provider Windows headless e la fase desktop multinodo.


## Compatibilità prima dell’attivazione dei file grandi

Le normali chiamate MCP non installano o migrano gli helper. Un client già
aperto conserva però il proprio modulo locale: lo Stop dei client `ed40e6f`
e `6a6877c` non conosce i nuovi job `@file-v2`. La riproduzione con moduli Git
originali e producer attuale in TEMP annulla la riga del job, lasciando endpoint
in preparazione, cleanup non confermato e prenotazione disco trattenuta; gli
scan del runtime non la riparano. Le stesse chiamate remote usano invece il
receiver installato.

Le funzionalità nuove restano disabilitate durante la correzione separata.
Il vecchio Stop deve fallire senza modificare righe quando non può eseguire
gli hook richiesti; la verifica comprende endpoint già fermati e transazioni
che ripristinano anche hook e permit in caso di errore. Questa compatibilità
non richiede di interrompere i client che continuano a usare i lavori legacy.
Le nuove azioni di copia saranno qualificate con sessioni MCP aggiornate.
