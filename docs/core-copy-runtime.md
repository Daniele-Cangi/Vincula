# Copie autonome nel Core Linux

Il nuovo runtime sposta nel worker Core il ciclo di consegna dei blocchi.
Il server MCP accoda una richiesta immutabile e può chiudersi; non possiede il
processo di copia. L'autorità di questo incremento è Linux. Windows resta
utilizzabile come client e destinatario, con i permessi dell'account configurato.
Il provider Windows in uscita completamente headless resta separato.

Il codice è un incremento del branch di sviluppo: non implica merge, riavvii
o aggiornamenti dei servizi già installati sui tre PC.

## Uso da un agente

I cinque tool aggiunti portano la discovery del branch a 39 strumenti:

1. `get_copy_runtime_info` legge opt-in e presenza del worker. La disponibilità
   locale non certifica i destinatari né il trasporto.
2. `prepare_large_copy` prepara l'intento per un manifest esistente. Prima si
   creano gli endpoint con `start_large_transfer` senza avanzare la copia; il
   job originale di preparazione dell'export deve essere già accodato o concluso.
3. `start_large_copy_run`, con `purpose="enrollment"`, accoda un run che ottiene
   i due binding autenticati. In `ask` attende le decisioni owner-local esatte.
4. Dopo che `get_large_copy_run` conferma la riconciliazione dell'enrollment,
   `start_large_copy_run` con `purpose="copy"` e un nuovo UUID accoda la copia.
   Riutilizzare lo stesso UUID e la stessa richiesta se si perde una risposta.
5. `stop_large_copy_run` registra il fence e chiede l'arresto del guardian
   originale. Non dichiara rollback o assenza di effetti remoti.

L'agente non sceglie socket, credenziali, comandi SSH o percorsi di staging.
Il Core legge esclusivamente il catalogo esplicito del servizio. La preparazione
e la preflight sono fuori dalle transazioni SQLite; il controllo di consenso,
storia, generazione e binding viene ripetuto prima degli effetti.

## Configurazione e consenso

La policy `copy-runtime-policy` parte disabilitata, con un solo controller I/O
attivo ammesso. L'operatore può scegliere da uno a quattro controller. Questo
limite è distinto da `max_jobs` dei calcoli: prepare e commit possono avanzare
anche quando `max_jobs=1` e il controller sta aspettando i rispettivi esiti.

Servono anche gli opt-in esistenti per file, metadati e binding, oltre ai grant
delle cartelle. `full` preautorizza entro questi opt-in e i permessi OS; `ask`
mantiene le decisioni esatte sul manifest, sui file e sui binding. Nessun tool
MCP modifica policy, approva richieste o accetta prove di cleanup dal chiamante.

Un ricevente associato può preparare il binding in ingresso usando la
propria identità nel catalogo configurato per la chiave SSH gestita.
Questo vale anche con un catalogo che contiene il solo nodo locale. Il
catalogo esplicito del servizio ha precedenza quando è configurato.
Il ricevente applica le policy locali, i grant e lo stato del trasferimento
prima di accettare il binding.

Sull’autorità, `large-copy-controller.json` contiene esattamente `version: 1`, `node_id` e il
percorso assoluto `registry_path`. Profilo e catalogo devono essere file regolari
protetti da scritture di altri utenti, per esempio con permessi `0600`. Il Core
fissa digest di profilo, catalogo, provider e 27 helper; una modifica impedisce
di lanciare un run precedentemente ammesso. Questi digest rilevano cambiamenti:
non sostituiscono l'installazione e la protezione OS del servizio.

Le CLI owner-local sono `copy-runtime-policy FILE [--expected-revision DIGEST]`
e `copy-runtime FILE` per info, enqueue, read e stop. Lo Stop di emergenza del
controller invalida anche i suoi run I/O senza fermare i calcoli estranei.

## Ownership, memoria e risultati

Ogni chiamata conserva un descrittore completo nel ledger prima dell'invio.
Un nuovo controllo nella transazione successiva verifica ancora il binding
corrente. Il worker, il controller e il guardian mantengono lock distinti; lo
slot locale viene liberato soltanto dopo la ricevuta originale e il drenaggio
confermato del processo posseduto. Un PID assente o un heartbeat scaduto non
sono prove di cleanup. Le quote dei destinatari restano indipendenti.

L'intento deve autorizzare una finestra logica di almeno 4 MiB tramite
`relay_budget_bytes`: budget più piccoli sono rifiutati prima dell'esecuzione.
Il campo non misura RSS, copie interne dei frame o memoria totale del processo.
Il controller consegna un blocco per volta, senza una terza copia completa su
disco. La sorgente conserva l'export immutabile e la destinazione i propri
blocchi durabili e l'assembly. Il pump limita input, output e stderr durante
l'I/O; 4 MiB è la dimensione logica del blocco, non un limite RSS del processo.
Una verifica dei blocchi esistenti precede le scritture. La ricevuta finale
esatta deve essere osservata prima di pulire lo staging dei due endpoint.

Il risultato privato del helper viene confrontato con le risposte registrate
nel ledger. Il cleanup dell'albero locale e quello degli endpoint sono due
prove separate. Una risposta persa conserva l'incertezza e il tentativo
originale: non autorizza un retry di un job o una nuova acquisizione automatica.

Se il worker cade dopo che il helper ha salvato il risultato completo e il
guardian ha attestato la chiusura dell'albero, il worker successivo riprende
la riconciliazione sullo stesso UUID. Verifica le ricevute già registrate e
chiude in una sola transazione lo slot I/O e il run usando le sole prove
locali già raccolte. Una ricevuta locale con un risultato incoerente, o
senza un risultato né un punto di ripresa verificabile, lascia il run
in stato `unconfirmed`.

Se il worker cade dopo aver riservato uno slot ma prima di autorizzare
l'avvio del processo, il successore può rimettere in coda lo stesso UUID.
Deve acquisire i lock del worker e del controller e verificare che
il registro sia privo di prove di esecuzione. Il database conserva la
vecchia riserva. La ripartenza usa una nuova autorizzazione di avvio e
ripete i controlli Ask o Full, delle risorse e dei binding. Se era già
stato richiesto Stop, il run viene annullato senza avviare la copia.

Durante la copia, una caduta può lasciare un punto di ripresa prima
della pubblicazione. Il nuovo worker lo usa quando il guardian ha
confermato la chiusura del processo e il registro contiene una sequenza
continua di risposte autenticate, senza tentativi di pubblicazione.
Il worker mantiene lo stesso UUID e prosegue con nuovi identificativi
per le chiamate. Ricontrolla i riferimenti dei blocchi sul sorgente,
riusa i blocchi già verificati o scritti e lascia al commit la verifica
dell'intero file.

Dopo l'accodamento, il worker recupera il job di commit dal suo UUID.
Il ricevente lo include nella risposta alla coda. Con i riceventi
precedenti si usa la prima risposta di stato già registrata dopo
l'accodamento. Il successore attende il risultato del job originale e
la ricevuta di pubblicazione, poi completa la pulizia degli endpoint.
Le ricevute di pulizia già registrate vengono confrontate con lo stato
corrente e riutilizzate. Le richieste con esito incerto richiedono
riconciliazione.

Se il worker cade dopo l'invio della richiesta di commit e prima di
registrarne la risposta, un ricevente aggiornato consente una verifica
aggiuntiva. Il job ha un UUID derivato dal run, dall'endpoint, dal suo
stato e dal binding. Una lettura autenticata conferma l'UUID e
l'impegno sul contenuto. Il registro conserva l'osservazione sul job
originale e la ripresa attende quel commit. Un job assente o diverso,
oppure un ricevente privo di questa funzione, lascia la richiesta
senza esito confermato.

Se manca la risposta a una scrittura di blocco, il successore chiede
al ricevente di verificare lo stesso blocco, con il binding originale
e il checksum già registrato. Il ricevente usa il lock dell'endpoint:
un blocco valido viene riusato, anche quando occorre ripristinarne
la registrazione locale. Un esito negativo consente di inviare di
nuovo gli stessi byte. La verifica resta nel registro della scrittura
originale e la ripresa procede sullo stesso UUID.

Dopo la pubblicazione, se il worker cade mentre manca la risposta
alla pulizia, il successore interroga l'endpoint originale. Una lettura
autenticata deve confermare la pulizia all'epoca immediatamente
successiva, lo spazio rilasciato, lo stesso contenuto e lo stesso job.
La verifica rimane associata alla chiamata originale. Se l'endpoint
mostra ancora dati temporanei o non conferma quello stato, la chiamata
resta in sospeso e la pulizia non viene ripetuta automaticamente.

## Limiti della prima versione

Restano da implementare il recupero delle altre chiamate incerte,
l'elezione di una nuova autorità, il rate limiter, le
garanzie di banda e i limiti OS rigidi di CPU/RAM. Le prenotazioni remote
dei run incerti restano in attesa di riconciliazione.
Lo Stop da un'altra origine fisica è stato collaudato con worker
isolati sui tre PC. Il rollout della copia autonoma sui servizi
operativi richiede una verifica separata. Le prove locali
con trasporto sostitutivo non certificano OpenSSH, le credenziali di
servizio o la rete Wi-Fi.

## Collaudo fisico da Ubuntu a Kali

Il candidato `747ba28` ha pubblicato **67.108.885 byte** in 17 blocchi
via OpenSSH su Wi-Fi. Ubuntu era autorità e sorgente. Gli endpoint
usavano worker e profili Full di prova, con una sola posizione
disponibile nel pool normale dell’autorità.

Il client MCP ha preparato gli endpoint, riconciliato l’associazione
dei binding e accodato la copia. Alla chiusura del client e del server
stdio, il run `df88a3ea-3a0f-412c-954e-686355cebcb8` era ancora attivo.
Il worker ha completato la pubblicazione, il cleanup dei guardian e il
rilascio delle prenotazioni e dello slot I/O. Un nuovo client ha recuperato
il run originale e la ricevuta degli stessi endpoint. Il file su Kali e
la sorgente hanno SHA-256
`fcedf8f917daec813444d182cc31521d6058351c72d6eb192aceb479d4aa1f6f`.

Sono trascorsi **317,757 secondi** dalla preparazione del piano al
completamento, compresa l’associazione dei binding. È una misura end to
end di una singola prova. Rimangono da qualificare la copia autonoma verso
il Lenovo e il recupero su nodi fisici.

Con `03b5224`, Kali ha ricevuto **4.194.325 byte** usando il catalogo del
solo nodo locale e la chiave SSH dell’associazione. Ha completato il
binding in ingresso con le policy locali abilitate, senza un file
`large-copy-controller.json` sul ricevente. Il nuovo client MCP ha riletto
lo stesso run dopo la pubblicazione. Lo SHA-256 a destinazione era
`dba5186838c4fc4dfd974a5ea16fbd85229bfc155390ebf03985ba44b6806ddd`;
prenotazioni, slot I/O e guardian risultavano rilasciati.

### Ripresa della pubblicazione su Wi-Fi

Il candidato `c28325e` ha pubblicato **4.194.325 byte** in due blocchi
da Ubuntu a Kali via OpenSSH. Ubuntu ospitava l'autorità e il sorgente.
I due PC hanno usato cartelle, chiavi SSH e worker dedicati al collaudo.
Il helper di prova su Ubuntu attendeva nelle due finestre di interruzione.

Dopo la chiusura del client MCP, il worker di prova su Ubuntu è stato
terminato una volta dopo la risposta all'accodamento del commit e una
seconda volta dopo la ricevuta di pulizia del sorgente. Entrambi i
successori hanno ripreso il run
`c4d8e402-7d47-4c5e-aacf-ea9337743af7`. Il database su Kali contiene un
solo job di commit, `33b457d0-90d0-48e6-b495-d4db787a5d7e`. Il registro
dell'autorità contiene una pulizia per endpoint. Entrambe le prenotazioni
e lo slot I/O sono stati liberati. Il file su Kali ha SHA-256
`dba5186838c4fc4dfd974a5ea16fbd85229bfc155390ebf03985ba44b6806ddd`.

La prova ha richiesto **52,789 secondi** dalla preparazione del
trasferimento alla riconciliazione, inclusi i due avvii del worker di
prova. La misura riguarda una sola esecuzione. Dopo il recupero, una nuova
sessione MCP ha riletto lo stesso run, gli stessi endpoint e la ricevuta.

Con `1d500cf` il primo arresto è avvenuto quando il job era già
presente su Kali ma la risposta alla coda era ancora assente dal
registro su Ubuntu. La ripresa ha osservato tramite OpenSSH il job
`3ce3d041-7e2b-5e1d-ad80-670e756a74af` e ha associato quella prova
alla chiamata originale. Dopo la seconda caduta, successiva alla
pulizia del sorgente, il run `4aaad02c-b720-4624-9cf9-f8342f9561a7`
si è concluso in **54,435 secondi** dalla preparazione del trasferimento.
Il database su Kali contiene un solo commit e nessuna prenotazione
attiva per la prova. I **4.194.325 byte** pubblicati hanno lo stesso
SHA-256 del collaudo precedente. Una nuova sessione MCP ha confermato
il run e la ricevuta finale.

### Ripresa di un blocco senza risposta su Wi-Fi

Con `9253003`, Kali aveva già salvato i primi **4.194.304 byte** del
trasferimento, mentre nel registro di Ubuntu mancava la risposta
alla scrittura. Il worker successivo ha verificato il blocco via
OpenSSH e trasmesso soltanto i 21 byte del secondo blocco. Il
registro del run `049e9d1e-4c42-47f8-b095-781b8fc17cc3` contiene una
sola richiesta di scrittura per indice e un solo commit.

Il file di **4.194.325 byte** pubblicato su Kali ha lo SHA-256 atteso.
Sono passati **52,378 secondi** dalla preparazione alla riconciliazione,
inclusi l'avvio dei due worker successori e la ripresa dopo la pulizia
del sorgente. Le prenotazioni sono state liberate e una nuova
sessione MCP ha riletto il run originale. La prova in cui il blocco
era assente è stata verificata con worker Linux isolati.

### Ricevuta dopo il crash, letta dal Lenovo

Il 12 dicembre un client MCP sul Lenovo ha letto via Ethernet il run
`049e9d1e-4c42-47f8-b095-781b8fc17cc3` dal Core di prova su Ubuntu.
Il ricevente OpenSSH temporaneo consentiva soltanto la lettura di
quel run. Usava una copia SQLite della cronologia del collaudo fisico,
dopo che i due worker successori avevano completato la ripresa. La
risposta coincideva con quella locale del Core e indicava lo stato
`finished`. Una richiesta con un diverso UUID di cronologia è stata
rifiutata. L'identità SSH di prova e il listener sono stati rimossi
al termine. Questo controllo qualifica il recupero della ricevuta
da un altro PC, con il run già concluso.

Una prova successiva ha avviato una nuova copia autonoma da Ubuntu
verso Kali, sempre con worker isolati. Dopo la chiusura del client
MCP di Ubuntu, il Lenovo ha letto il run
`26fd4a31-fe4b-4c2f-9f61-54ef554f60d9` ancora in esecuzione.
Dopo due arresti forzati del solo worker di prova, il Lenovo ha
riletto lo stesso run, concluso e riconciliato. Kali ha pubblicato
4.194.325 byte con lo SHA-256 atteso. Il registro conserva un solo
job di pubblicazione, due recuperi e una sola scrittura per blocco.
Lo slot I/O, le prenotazioni e le risorse del collaudo sono stati
rilasciati. La prova misura la lettura del run attivo da un altro
computer e il recupero del worker dell'autorità su Ubuntu.

### Stop dal Lenovo durante una copia autonoma

Il Lenovo ha usato il suo server MCP per fermare il run
`57aae19a-95ef-4a7d-87c9-48c92fc68aa7` su un Core isolato di Ubuntu
raggiunto via Ethernet. Il client originario era già chiuso. Kali aveva
salvato il primo blocco da 4 MiB via Wi-Fi mentre il collaudo tratteneva
la risposta. Il Lenovo ha letto il run attivo, ha verificato il rifiuto
di un UUID di cronologia e di un'epoca del controller diversi, poi ha
inviato lo Stop con gli identificativi originali.

La risposta è passata da `stopping` a `finished` con esito `cancelled`
e slot I/O locale libero. Il registro contiene una sola scrittura per
il blocco 0. Su Kali il file finale risultava assente e il registro
mostrava zero job di pubblicazione. La chiamata al ricevente rimaneva
in sospeso e il run risultava ancora da riconciliare. A prova terminata
sono stati rimossi il ricevente isolato, il listener e l'identità
temporanea del Lenovo.
[Ricevuta del collaudo](collaudi/2026-12-12-windows-cross-origin-copy-stop.json).

In una seconda prova abbiamo arrestato forzatamente il worker di
Ubuntu dopo la ricevuta locale di annullamento. Il worker successivo
ha conservato lo stato e il registro del run originale. Il Lenovo
ha riletto la stessa ricevuta e la chiamata al ricevente è rimasta
in sospeso. Una copia distinta ha poi usato lo slot I/O disponibile,
ha pubblicato un altro file su Kali con lo SHA-256 atteso e ha
completato la propria riconciliazione. Il file del primo run è
rimasto assente.

### Recupero della pulizia prima della ricezione delle risposte

Il candidato `5429572` ha pubblicato **4.194.325 byte** da Ubuntu a
Kali via OpenSSH su Wi-Fi. Il collaudo ha trattenuto prima la risposta
alla pulizia su Ubuntu e poi quella su Kali. Prima di ogni arresto
forzato del worker di prova su Ubuntu, il registro dell'endpoint
confermava la cancellazione dei dati temporanei e il rilascio della
prenotazione. Il registro dell'autorità aveva ancora la chiamata
in sospeso.

I due worker successori hanno collegato le letture di stato alle
stesse chiamate del run `1ef4b3d8-03d0-40c8-affe-aaeeeb7b38e0`.
Il registro contiene un solo job di pubblicazione e una sola
richiesta di pulizia per endpoint. Il file su Kali ha lo SHA-256
atteso. A fine prova risultavano liberi lo slot I/O locale e le
prenotazioni di entrambi gli endpoint. La misura di **38,771
secondi** include entrambi i riavvii del worker di prova.
[Ricevuta del collaudo](collaudi/2026-12-12-physical-copy-cleanup-recovery.json).

### Copia autonoma con destinazione Lenovo

Il 12 dicembre un worker Core isolato su Ubuntu ha pubblicato
**67.109.121 byte** in 17 blocchi sul Lenovo. Il collegamento SSH
autenticato portava le richieste a un dispatcher temporaneo, che
consegnava ogni frame al launcher Windows del pacchetto della PR
#69. Il launcher e il worker Windows hanno usato un catalogo e
una cartella di prova. Il dispatcher apparteneva al collaudo.

Dopo la chiusura del client MCP, il run
`3b8ee9e8-dc0a-4b47-b671-e26125c2dad2` ha completato la copia in
**140,569 secondi** dalla preparazione del piano. Su Windows
c'era un solo job di pubblicazione e lo SHA-256 del file coincideva
con quello calcolato su Ubuntu. Entrambi gli endpoint hanno
rilasciato le prenotazioni. Un nuovo client ha riletto lo stesso
run concluso. Il collaudo del ricevente Windows operativo dal
proprio ingresso SSH associato è ancora da eseguire.
[Ricevuta del collaudo](collaudi/2026-12-12-lenovo-autonomous-copy.json).

## Qualificazione locale

La [ricevuta del collaudo](collaudi/2026-11-28-core-copy-local.json) registra i
digest dei 27 helper e del fixture. Dopo le correzioni finali passano 161 test
mirati con warning trattati come errori. La prova con tre worker effettivi usa
64 MiB più 257 byte, 17 blocchi, un solo slot CPU per worker e chiude il vero
client/server MCP stdio prima di lasciare avanzare la copia. Hash finale,
ricevuta di pubblicazione, cleanup dei guardian e slot I/O liberi sono verificati.
Il trasporto del fixture esegue i ricevitori locali e non prova SSH o la rete.

La prova di ripresa usa tre processi Linux isolati e due blocchi per un
totale di 4 MiB più 257 byte. Il test invia `SIGKILL` all'autorità dopo
la pubblicazione e la ricevuta locale, prima della scrittura dello stato
finale. Il nuovo worker chiude il run originale, conserva il registro
delle chiamate e libera lo slot I/O. Il file di destinazione mantiene
lo SHA-256 atteso. Il trasporto locale della prova sostituisce OpenSSH.

Un secondo collaudo invia `SIGKILL` all'autorità alla stessa scala,
dopo aver scritto il permesso di avvio su disco e mentre SQLite indica
ancora che l'avvio è inibito. Il nuovo worker conserva il vecchio permesso
nel registro, usa lo stesso UUID con una nuova riserva e pubblica il file
con lo SHA-256 atteso. La nuova tabella del registro si aggiunge con una
migrazione che conserva le righe già presenti.

Un terzo collaudo invia `SIGKILL` all'autorità appena registrata la
scrittura del primo blocco di un file di due blocchi. Il successore
conserva il prefisso del registro, scrive solo il blocco restante e
accoda una sola pubblicazione. Il file risultante ha lo SHA-256 atteso.

Il collaudo della pubblicazione invia `SIGKILL` all'autorità due volte,
prima dopo la risposta all'accodamento e poi dopo la ricevuta di
pulizia del sorgente. Il trasferimento termina con un unico job di
commit, una pulizia per endpoint e lo SHA-256 atteso.

Due collaudi interrompono il worker durante la prima scrittura.
Nel primo il ricevente ha salvato il blocco prima dell'interruzione,
nel secondo la richiesta è rimasta nel registro del mittente. Il
successore verifica rispettivamente la presenza e l'assenza del blocco.
Entrambi i trasferimenti pubblicano un solo file con lo SHA-256 atteso.

La suite completa precedente agli ultimi due fix del pool passa 841 test,
con 21 esclusioni di piattaforma; la ricevuta distingue questa baseline dalla
qualificazione finale mirata. Lo smoke SDK verifica 39 tool e cataloghi isolati.
CI Windows/Linux e collaudo fisico del nuovo runtime restano verifiche separate.

La [qualificazione dopo review](collaudi/2026-11-28-core-copy-review-fixes.json)
aggiorna i digest e registra 190 test mirati passati con warning come errori.
Include l'autorità coincidente con la destinazione in `ask`: tre attese sul
nuovo contenuto non inviano dati; la decisione esatta consente la copia e Stop
durante l'attesa conserva il blocco sui dati e le prenotazioni. L'attesa
mantiene consenso e policy del controller, storia, generazione e scadenza;
le operazioni dati mantengono tutti i controlli locali dell'endpoint.

Il fixture usa un interprete privato `0700` con librerie del runner, senza
allentare i controlli del prodotto o dichiarare una toolchain ermetica. Il
test CAS copia le pagine SQLite e verifica il timestamp esatto, evitando la
conversione attraverso testo SQL. L'annotazione del lock descrive il suo
context manager reale; il corpo operativo del pump resta identico alla
qualificazione storica, che conserva i propri digest separati.

La [verifica dello stop del worker](collaudi/2026-11-28-core-copy-stop-outcome.json)
registra 193 test mirati passati sul successivo fix: un helper interrotto per
shutdown locale resta `cancelled` anche se la registrazione SQL dello Stop è
ritardata; un'uscita zero conserva la priorità come `completed`. Una barriera
controllata riproduce la corsa, senza allentare custody o prove di cleanup.
Il fixture del pool misto osserva separatamente rilascio del primo posto,
ammissione della capability e avvio del suo programma, mantenendo la prova
di concorrenza effettiva. Timeout del prodotto e freshness restano invariati.

La [verifica del limite metadata](collaudi/2026-11-28-core-copy-completed-capacity.json)
registra 196 test mirati passati. Il fixture reale imposta un solo enrollment
pendente ammesso: dopo la copia verificata il metadata originale viene
fermato e confermato nella stessa transazione della riconciliazione, e un
nuovo intento viene accettato mantenendo entrambi i record nella storia.
Questo ritiro riguarda soltanto la copia completata, dopo tutte le prove
precedenti; il solo enrollment, i runtime stranieri e i successori restano
protetti. Non introduce cancellazioni di storia, TTL o nuove operazioni remote.
