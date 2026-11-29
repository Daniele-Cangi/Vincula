# Collaudo dei piani nativi e delle quote

Il 28 novembre 2026 l’incremento della [PR #27](https://github.com/Daniele-Cangi/Vincula/pull/27)
è stato qualificato con copie temporanee sui tre PC. La revisione del codice
è `211b69f6aaa3346fbd34a195ac7aa9c3d4eb46dc`; la [ricevuta JSON](collaudi/2026-11-28-resource-scheduling.json)
conserva hash dei nove helper, log e risultati. I servizi installati non sono
stati aggiornati. Non sono stati modificati credenziali, impostazioni SSH,
policy produttive, finestre o consensi desktop, e non sono stati riavviati PC.

## Risultati

| Livello | Esito |
| --- | --- |
| Suite completa locale, warning fatali | 508 test, 18 skip specifici di piattaforma, nessun errore |
| Ubuntu fisico, profili temporanei | 104 test, 5 skip, nessun errore |
| Kali fisico, profili temporanei | 104 test, 5 skip, nessun errore |
| Windows fisico, profili temporanei | 104 test, 3 skip, nessun errore |
| Windows, pool dopo l’allineamento del profilo temporaneo | 14 test passati; directory effettiva dei tre programmi verificata |
| Sei ripetizioni diagnostiche Windows del caso concorrente | Tutte passate |
| Piano su tre destinatari reali | Tre programmi nativi senza registrazioni, log attesi, exit code 0 |
| Quote e Stop nel piano reale | Due programmi in esecuzione, terzo in attesa; Stop cancella tutti e libera le prenotazioni dopo pulizia |
| Ripetizione del piano reale | Stessi UUID, numero di job invariato |
| Chiusura dei tre receiver di prova | Worker exit 0, nessuna prenotazione, stato fermo, cartelle temporanee rimosse |

Gli stessi test pubblici si eseguono con l’ambiente Python del progetto:

```bash
python -B -W error -m unittest discover -s agent -p 'test_*.py'
python -B -W error .github/scripts/mcp_smoke.py
python -B -W error -m unittest discover -s tools -p 'test_*.py'
```

La matrice hosted Windows/Linux, Python 3.10 e 3.14, è passata su `f831383`.
Quella revisione precede l’ultima correzione della directory legacy Windows:
i [check della PR](https://github.com/Daniele-Cangi/Vincula/pull/27/checks)
documentano separatamente il risultato sull’head finale. Il [resoconto Sonar](collaudi/2026-11-28-resource-sonar.md)
identifica la prima analisi e conserva i follow-up di manutenzione.

## Cosa è stato provato

Client e server MCP stdio reali, con worker privati, verificano `ask`, digest
esatto, `full`, due processi sovrapposti, terzo in coda, Stop circoscritto e replay
senza effetti duplicati. Le prove di crash usano soltanto worker temporanei:
Linux controlla i discendenti separati dalla sessione; Windows osserva gli
handle originali e i Job Object. Le ricevute vincolano job, generazione e nonce.

Per il piano fisico il server nuovo ha usato tre receiver temporanei: un
processo locale Ubuntu e RPC su collegamenti SSH autenticati e già fissati a
Windows e Kali. Il driver sostituisce soltanto il trasporto verso questi
receiver. Non è una sessione del vero Codex collegata al servizio installato.
Il secondo coordinatore è emulato su Ubuntu con un journal vuoto e un diverso
ID locale. L’indisponibilità dell’autorità blocca soltanto le sue richieste di
metadati nel driver; non scollega il Wi-Fi. Queste distinzioni restano esplicite
nella ricevuta.

## Correzioni e limiti osservati

Il primo giro CI ha rilevato race di teardown: le cartelle venivano rimosse
prima della pubblicazione delle ricevute o della chiusura dei guardian. Le
fixture ora attendono la lock Linux o gli handle Windows originali. Due vecchie
iniezioni Windows sono state adattate al nuovo confine dei processi: perdita
dell’ack dopo il contenimento, e file `ready` realmente aperto durante il
risultato nativo. Gli errori di pulizia non sono stati ignorati.

La CI su `08d4ea5` ha poi rilevato che la fixture del pool reimpostava `ROOT`
nel worker e nel guardian, mentre il launcher lo ricalcolava da `LOCALAPPDATA`.
La cartella dell’account esisteva sul PC fisico e mancava sui runner puliti:
il programma falliva prima dell’avvio con `WinError 267`. La fixture ora passa
`LOCALAPPDATA` temporaneo soltanto al processo figlio, e verifica la directory
effettiva di tutti e tre i programmi. L’ambiente del padre e le cartelle
dell’account reale non vengono modificati. La suite pool nativa passa tutti
i 14 test dopo questa correzione; il codice prodotto è invariato.

La review GitHub ha rilevato inoltre che i programmi registrati Windows
ereditavano la directory temporanea degli ack. La correzione conserva `ROOT`
per payload legacy e shell; le invocazioni native mantengono la directory
approvata. Il test reale usa script e input relativi, verifica exit code 7 e 17
e conserva gli output dopo la rimozione degli ack.

Un primo collaudo Windows da 102 test ha incontrato un timeout di avvio nel caso
con due alberi di processi concorrenti. La causa non è stata dimostrata. Dopo
l’aggiunta delle diagnostiche il caso ha superato sei ripetizioni e le suite
complete successive; il fallimento originale rimane registrato, senza
dichiararlo risolto per la sola assenza di nuove riproduzioni.

Le quote sono cooperative, senza hard cap OS CPU/RAM/GPU. Le GPU sono coperte
da fixture sintetiche, non da un benchmark GPU distribuito. Non è stata misurata
un’accelerazione del carico con questo incremento; rimane valido il benchmark
a freddo precedente, più lento del locale nel totale. Il protocollo file Core
resta limitato a 64 MiB. Il rollout dei nuovi tool nelle sessioni installate,
il benchmark aggiornato e gli altri incrementi del [piano](piano-infrastruttura-multinodo.md)
rimangono attività distinte.

## Integrazione del 29 novembre con il desktop già unito

La revisione `52788ec22412ebc9423a7aed59ae625ec30716e7` integra `main`
dopo la PR #26 e corregge il controllo di preservazione del setup Linux.
La telemetria `resource_worker` deve poter cambiare durante startup e heartbeat;
identità, policy, richieste, claim e storia degli arresti rimangono protetti.
La sola nuova retirement del predecessore verificato è ammessa durante il drain.
Le regressioni riproducevano il falso fallimento prima della correzione.

Su quella revisione passano 627 test locali, con 21 esclusioni di piattaforma,
cinque test tool e lo smoke MCP stdio isolato. Copie temporanee sui tre PC
eseguono 69 test ciascuna: nessuna esclusione su Ubuntu/Kali e 47 test Linux
esclusi su Windows. Sono verificati setup, pool, catalogo comune e MCP privato;
file dei worker produttivi invariati e processi di prova terminati con exit 0.
Nel setup i comandi systemctl e le lock sono ancora simulati: le API delle
risorse e SQLite sono reali, senza installare servizi sui PC.

La matrice hosted di `52788ec` passa tre host su quattro. Windows/Python 3.10
incontra una scadenza nella preparazione della fixture desktop a tre endpoint,
prima dell'asserzione sulla perdita dell'origine. La correzione successiva
modifica soltanto il test: clock controllato condiviso da coordinatore e
supervisori, expiry esplicita dopo la barriera `running`, nessun rinnovo né
nuovo avvio della sessione scaduta. TCP, autenticazione, thread, processi guardian
e timeout socket/asyncio rimangono reali; il clock riprende prima del cleanup.
I 24 test del coordinatore passano. Questa prova verifica l'ordine degli eventi,
senza misurare una SLA di startup; nessun timeout di prodotto è stato cambiato.
I check sull'head successivo documentano separatamente l'esito finale della CI.


## Core installato e origini fisiche, 29 novembre

Il runtime `6a6877cb9b9539c1e0892285c52699b9c74f265d` è ora installato su
Ubuntu, Windows e Kali: nove helper, worker protocollo 2 e accesso completo
con esecuzione nativa preautorizzata. La [ricevuta del rollout MCP](collaudi/2026-11-29-installed-core-mcp.json)
separa queste prove dai receiver temporanei del 28 novembre. Cronologia,
identità, policy e permessi dei file sono stati conservati. Su Kali un primo
avvio dell'operatore è fallito nel controllo di una directory scrivibile dal
gruppo, lasciando chiusa l'ammissione. Il recupero esplicito della stessa
operazione ha verificato i file e lo stato già migrato, completato il solo
avvio mancante e riaperto l'ammissione; non ha ripetuto migrazione o pubblicazione.

Le configurazioni MCP salvate sui tre PC puntano al sorgente nuovo. È cambiata
solo l'ultima stringa degli argomenti Vincula: comando, flag, ambiente e altri
byte TOML sono rimasti invariati. I permessi dei file sono conservati; su
Windows il descrittore finale è identico. Su Ubuntu e Kali è stata rimossa
la sola scrittura del gruppo dalla cartella `.codex` (`0775` → `0755`).

Tre nuove sessioni SDK MCP stdio, una per origine fisica e avviate con quelle
configurazioni, vedono 27 strumenti, tre nodi disponibili e risorse fresche.
Ubuntu ha fissato un piano con tre piccoli comandi nativi: un comando per PC,
tutti conclusi con exit code 0. Kali e Windows hanno prima letto il piano
originale, poi ripetuto la richiesta immutabile: stesso manifest, stessi job e
stessi orari di creazione e fine. Nessuna nuova esecuzione o registrazione.
Windows è stato verificato in una task temporanea interattiva dello stesso
utente, a integrità Medium, rimossa solo dopo la conclusione positiva del
processo originale. Nessuna task esistente è stata cambiata.

Un precedente driver Windows avviato dentro SSH non riusciva a consegnare lo
stdin framed; la sessione indipendente passa anche verso Kali. Non viene
attribuita una causa non dimostrata al limite del driver annidato. Su Kali
è stato necessario ripristinare la rotta locale Wi-Fi mancante: il presente
collaudo non prova che la rotta persista dopo un altro cambio rete o reboot.

Non sono stati riavviati PC o client Codex già aperti, né modificati desktop,
appunti o credenziali. La prova usa veri client SDK e worker installati;
non è un nuovo collaudo guidato dal modello nell'app Codex. I client già
collegati rimangono compatibili e non sono stati interrotti per ricaricare
i quattro nuovi strumenti. Non sono stati misurati speedup o hard cap OS.
