# Base di integrazione con Vincula Discovery

`get_discovery_info` aggiunge al MCP del Core una vista delle associazioni
Discovery presenti sul computer di origine. Il bridge è opzionale: rileva
l'installazione locale e usa il contratto JSON della CLI, senza importare il
pacchetto Discovery nel processo Core o aggiungere dipendenze al suo runtime.
Core rimane compatibile con Python 3.10; Discovery usa il proprio interprete.

Il contratto iniziale è stato verificato in sola lettura sul commit Discovery
[`d40671c`](https://github.com/NOEMETRA/Vincula-Discovery/tree/d40671cbad861fff4886a636d161aaab2b3d0f2e),
versione 0.10.0. Il bridge distingue la propria versione di risposta dalla
versione dello schema Discovery. Non impone quella specifica versione del
pacchetto quando lo schema pubblico resta compatibile.

## Uso da un agente

Il tool non richiede argomenti. Osserva le associazioni locali e le correla con
gli alias D8 già presenti nel catalogo Core corrente. Un agente può quindi
consultare `list_nodes` e `get_node_resources` usando l'UUID Core collegato.
Il registro viene riletto dalle normali chiamate MCP: un nuovo collegamento nel
catalogo non richiede di riavviare ogni client.

| Risultato | Significato |
| --- | --- |
| `available` | Snapshot e schema supportati; anche una lista vuota è valida. |
| `unavailable` | Stato o runtime assente, occupato o non consultabile. |
| `unsupported` | Versione dello schema Discovery non supportata. |
| `invalid` | Documento, tipi, identità duplicate o dati locali non validi. |

Le proprietà `bridge_schema_version`, `discovery_schema_version` e
`discovery_package_version` consentono di distinguere i due contratti.
I nuovi campi facoltativi del provider vengono ignorati; nuovi valori testuali
ben formati rimangono metadati opachi quando il bridge non li riconosce.
Lo schema principale sconosciuto viene segnalato senza alterare il catalogo.

Il bridge cerca il runtime D9 nella directory di stato standard:

- Windows: `%LOCALAPPDATA%\VinculaDiscovery\runtime`;
- Linux: `${XDG_STATE_HOME:-$HOME/.local/state}/vincula-discovery/runtime`.

Supporta anche il comando `vincula-discovery` installato nel PATH. Lo stato
standard deve già esistere. Non vengono richiesti percorsi o comandi all'agente;
gli override del modulo Python servono a operatori e test, e non sono parametri
del tool MCP.

## Associazione, collegamento e autorizzazione

Discovery D4/D9 autentica le identità del proprio servizio. Il collegamento D8
aggiunge l'alias `discovery-<UUID Discovery senza trattini>` a un UUID Core già
registrato. Questi UUID rimangono distinti; lavori e riferimenti Core conservano
la propria identità.

| Campo del peer | Significato |
| --- | --- |
| `state`, `policy`, `presence`, `last_seen` | Osservazioni pubblicate da Discovery. La policy corrente è `presence_only`. |
| `associated_unlinked` | Associazione Discovery presente, senza un collegamento Core osservato. |
| `linked` | L'alias D8 identifica un solo nodo Core esistente. |
| `ambiguous` | Più corrispondenze: nessun destinatario selezionato. |
| `existing_core_node_ids` | Collegamenti già osservati, conservati anche se Discovery è pendente o revocato. |
| `core_authorization: unobserved` | Il bridge non deduce né cambia i permessi di esecuzione Core. |

Il campo `address` è l'indirizzo osservato dalla connessione Discovery e può
essere quello di un NAT. Non è un endpoint SSH. Il bridge non lo trasforma in
una rotta, non autorizza candidati mDNS e non installa chiavi o programmi.
Il [collegamento Professional](professional-discovery.md#revoca-dallorigine-core)
verifica l’autorizzazione nel profilo Discovery associato prima di usare la
rotta Core. Una presenza offline può coesistere con un collegamento Core
funzionante. Il bridge di inventario resta una lettura separata.
Ask e Full continuano a governare le operazioni Core entro i permessi OS.

## Lettura dello stato e test

La CLI corrente `peers` inizializza tabelle mancanti. Il Core la esegue soltanto
su una copia SQLite coerente in una propria directory temporanea privata.
L'originale viene aperto con `mode=ro` e `query_only`; non vengono modificati
schema, associazioni, policy o dati logici. SQLite può comunque usare il normale
bookkeeping WAL/SHM: la prova non promette zero scritture fisiche a ogni sidecar.
La directory temporanea viene rimossa al termine.

Consultazioni, output, dimensione della copia e numero di record sono limitati.
Un errore del provider produce uno stato strutturato; non blocca gli altri
strumenti Core. Diagnostiche private, certificati e digest dei token non vengono
restituiti agli agenti.

Ogni comando del provider ha un guardian dedicato. Su Linux il guardian adotta
e raccoglie anche i discendenti che cambiano sessione; su Windows assegna il
launcher al proprio Job Object prima di consegnargli gli argomenti. Il processo
MCP resta esterno a questo controllo del ciclo di vita. Il risultato viene
pubblicato dopo la pulizia dell'albero posseduto e la chiusura del suo reader.
Non vengono aggiunti limiti ai programmi eseguiti dall'agente.

Il timeout del comando prevede fino a tre secondi ulteriori per la pulizia e
due per avvio e resoconto del guardian. Una ricevuta tardiva viene riconciliata
dagli handle originali alla richiesta successiva, senza rieseguire il vecchio
comando. Senza prova della pulizia vengono sospesi solo altri avvii di questo
lettore metadata. Il SIGKILL esterno del guardian Linux può impedire tale prova:
questo incremento non configura nuovi cgroup o policy OS e non promette quel
contenimento più forte.

I test usano database e CLI di prova in directory Core private. Verificano copie
con WAL, stato mancante, schema futuro, campi aggiuntivi, identità duplicate,
collegamenti preesistenti e mancata modifica del database originale. Il client
MCP reale verifica pubblicazione del tool, annotazione di sola lettura e risposte
strutturate. Queste prove non certificano ancora un'installazione Discovery
operativa sui tre computer.

## Passo successivo: associazione e Core pronto

Il protocollo Discovery corrente non trasporta endpoint SSH, chiave host,
chiave pubblica del controller o capacità del worker Core. La prima base rende
visibili associazioni e collegamenti; l'onboarding automatico richiede ancora
un passo Core che leghi quei dati all'identità associata e alla scelta Ask/Full
del proprietario, installi il runtime e verifichi un lavoro reale.

Si riutilizzano attivazione, identità e continuità Discovery, insieme al registro,
alla [configurazione del proprietario](node-owner-access.md) e ai worker Core.
L'obiettivo del [piano multinodo](piano-infrastruttura-multinodo.md) resta aggiungere,
associare e autorizzare un computer e renderlo utilizzabile senza ulteriori
istruzioni manuali. Discovery e Mobile restano repository indipendenti.
