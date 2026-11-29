# Collaudo del recupero distribuito — 22 novembre 2026

Il collaudo ha usato Ubuntu, Windows e Kali reali con tre worker temporanei. Ogni host aveva sorgenti, profilo, configurazione e database separati in un namespace QA. Gli ambienti virtuali esistenti fornivano soltanto l'interprete: sorgenti, configurazioni e worker di produzione non sono stati aggiornati o fermati.

L’**harness SSH/MCP isolato con ambiente adattato** indirizzava le RPC verso HOME/LOCALAPPDATA QA e verificava che anche gli staging SFTP appartenessero alle cartelle temporanee. Riutilizzava le route SSH autorizzate e gli agenti di firma esistenti, incluso il socket della sessione utente Kali.

## Risultati

- Snapshot del collaudo con **88 test nella suite**. Windows ha eseguito con successo 77 test e ne ha esclusi 11 specifici Linux; Kali ne ha eseguiti 86 e ne ha esclusi 2 specifici Windows. `DeprecationWarning` e `ResourceWarning` erano errori fatali. Superati anche smoke MCP, catalogo CLI e bridge PowerShell reale con manifest intermedi e grandi.
- Una capability ha elaborato file sui tre worker. Sono stati completati **3 trasferimenti reali in 4 passaggi SFTP**, includendo una staffetta tra due nodi remoti.
- Un lotto distribuito è terminato sui tre PC. Nei soli profili QA, Windows è poi passato ad `ask`, mentre Ubuntu e Kali mantenevano `full`: i nuovi lavori Windows sono rimasti in attesa, così come un'importazione che richiedeva approvazione.
- Dopo la chiusura della sessione MCP iniziale, nuove sessioni fisiche su Kali e Windows hanno recuperato lotti e capability conservando identificativi originali, timestamp di creazione, risultati e approvazioni pendenti. Anche gli identificativi dei trasferimenti sono rimasti invariati.
- L'audit ha verificato **79 RPC remote**, tutte nei namespace QA. Le letture di recupero hanno prodotto 32 richieste alle destinazioni da Windows e 36 da Kali, limitate a lettura di manifest, stato, provider e trasferimenti esistenti. Nessun nuovo avvio, accodamento, staging, commit, trasferimento o accesso SFTP è stato richiesto dal recupero. Le righe dei database risultavano identiche prima e dopo le letture.
- La revoca esplicita di un provider QA è stata segnalata senza nuovi effetti. Tutti i worker temporanei sono stati arrestati e attesi; cartelle QA rimosse e assenza di processi QA residui verificata.

## Problemi individuati e corretti

1. Il journal trattava la revisione del provider come un digest SHA256. Le revisioni reali sono valori `UUID.hex` di 32 caratteri: ora hanno un validatore distinto dai digest di 64 caratteri, con regressione sul percorso registrazione → piano → journal.
2. I manifest Windows intermedi potevano superare il limite della riga di comando dopo l'espansione base64/UTF-16. Tutte le nuove operazioni journal `store` su Windows usano ora stdin limitato e un comando di lunghezza costante; letture journal e piccoli RPC precedenti restano compatibili.

## Limiti della prova

L'indisponibilità dell'origine era **emulata nel harness**, dopo la chiusura della sua sessione MCP: nessuna rete reale è stata interrotta. Il recupero remoto richiede un manifest già pubblicato; i piani storici locali restano leggibili. Invii simultanei dello stesso identificativo da origini indipendenti, senza una replica nota, non dispongono ancora di autorità globale o CAS: il protocollo non garantisce esecuzione globale exactly-once.

## Verifica sul runtime operativo — 28 novembre 2026

La [ricevuta verificabile](collaudi/2026-11-28-operational-batch-recovery.json)
registra un lotto sui worker operativi Ubuntu, Windows e Kali. Gli entry point
MCP dei client Ubuntu e Kali selezionavano la release `ed40e6f`. A differenza
del precedente harness, esecuzione e recupero usano il vero SDK MCP e i normali
helper installati, senza sostituire le RPC con adapter del collaudo.

Una definizione sintetica con nome univoco è stata registrata temporaneamente
su ciascun nodo. Il programma attende sei secondi e stampa un token, il nodo
e il risultato deterministico `760761`; non è un benchmark. Prima della prova
le tre code non contenevano lavori attivi. `submit_batch` da Ubuntu ha
restituito tre UUID originali accodati; il contesto del client è poi stato
chiuso. I tre lavori sono stati riletti dopo la chiusura, completati con codice
zero e stderr vuoto. Sul solo Ubuntu origine il timestamp di fine è confrontato
con quello della chiusura sullo stesso host; gli orologi dei peer non sono stati
qualificati per una misura causale fra macchine.

Un nuovo client MCP sul vero Kali ha usato una copia temporanea del proprio
catalogo, nella quale la sola rotta verso Ubuntu era assente. Il catalogo
operativo è rimasto invariato. Kali non possedeva la voce del lotto nella
cache locale dell'origine; `get_batch` ha recuperato il manifest replicato e
gli identificativi originali. Due letture consecutive hanno ritrovato i lavori
Windows e Kali completati con codice zero; `read_job` ne ha verificato token
e risultato. Il lavoro Ubuntu è stato segnalato indisponibile soltanto nella
sua voce. Il successore non ha chiamato tool di avvio. Al termine, una sola
riga job per nodo conservava l'UUID iniziale: nessuna esecuzione duplicata.

Le tre definizioni temporanee sono state rimosse soltanto dopo il controllo
degli argv originali e dello stato terminale dei rispettivi lavori. Storia e
manifest sono conservati. Non sono stati richiesti cambi a policy, chiavi,
helper, GUI, rete o servizi; nessun PC è stato riavviato. Il primo tentativo di
lettura del harness si è fermato prima di MCP perché presumeva un override
del catalogo nell'ambiente Kali; la correzione usa il percorso predefinito
quando manca. È stata corretta anche una comparazione fra tuple e liste nel
verificatore, prima del tentativo riuscito. Le diagnostiche restano conservate.

Questa prova verifica il recupero del lotto v1 con programmi registrati e
isolamento logico dell'origine dal client successore. Non spegne Ubuntu,
non interrompe una rete reale e non qualifica i workflow di capability o il
nuovo runtime autonomo di copia in bozza. Non attesta la versione del codice
già caricato nei processi worker e non sostituisce i relativi collaudi.
