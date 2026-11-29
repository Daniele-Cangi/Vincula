# Compatibilità degli stop durante un cambio di runtime

Un processo Python già aperto può conservare in memoria il vecchio dispatcher anche dopo l'aggiornamento dei file. Le revisioni `ed40e6fadf606c4a575abd0125ad95ec44848560` e `6a6877cb9b9539c1e0892285c52699b9c74f265d` fermano i job generici senza conoscere gli hook dei trasferimenti grandi. Applicare quello stop a un nuovo job `@file-v2` potrebbe cancellare la riga del job lasciando aperti endpoint, tentativo e prenotazione disco.

Il database preparato dal runtime corrente rifiuta queste transizioni senza un permesso transitorio esatto:

| Programma | Stato precedente | Stato richiesto |
| --- | --- | --- |
| `@file-v2` | `pending` oppure `queued` | `cancelled` |
| `@file-v2` | `running` | `stopping` |

Il trigger `file_job_stop_compatibility` richiede una riga in `file_job_stop_permits` per la stessa tupla `(job_id, from_state, to_state)` e la consuma durante l'aggiornamento. Il controllo vale anche se l'endpoint risulta già fermo: la sua fase da sola non prova che il chiamante abbia gestito il tentativo corretto. Non cambia il protocollo wire e non assegna privilegi aggiuntivi.

`request_stop` corrente apre un savepoint nella transazione del chiamante, esegue prima il vero hook `large_files.stop_job`, emette il solo permesso necessario e aggiorna il job. Per un tentativo mai avviato, esegue poi il vero hook di finalizzazione già previsto dal protocollo. Per un job running richiede lo stop, senza dichiarare cleanup o liberare risorse. Il permesso è già consumato prima della finalizzazione e nessuno viene committato. Se un hook fallisce, il savepoint annulla anche gli effetti precedenti e l'eventuale permesso, persino se il chiamante cattura l'errore e mantiene la propria transazione aperta. L'assenza dello schema non abilita una scorciatoia.

Un vecchio dispatcher riceve `File job Stop requires current protocol hooks` e non modifica le righe. L'operatore deve usare un runtime aggiornato; ripetere il comando vecchio non ripara il trasferimento. Questa barriera di compatibilità non protegge da SQL arbitrario dello stesso proprietario con accesso completo: quell'account controlla già database e software.

## Preparazione e limiti

Lo schema `jobs.FILE_STOP_SCHEMA` fa parte della preparazione del database corrente. Un aggiornamento operativo deve prepararlo e verificarlo nella procedura revisionata prima di abilitare i nuovi trasferimenti; copiare il solo `jobs.py` non installa un trigger. Le normali chiamate RPC non inizializzano né migrano un ROOT esistente. Non usare `initialize` di un vecchio processo per aggiornare un nodo.

Il rifiuto non aggiorna automaticamente i client già aperti e non li sostituisce con un proxy. Registrazione dei programmi, esecuzione nativa e relativi stop legacy mantengono il comportamento precedente. La barriera non introduce una conferma di cleanup del filesystem, di un processo o di una connessione remota.

## Audit degli scrittori di stato

| Scrittore | Valutazione |
| --- | --- |
| `jobs.request_stop` | Le due transizioni protette passano dagli hook e dal permesso monouso. |
| `jobs.decide` | Il rifiuto di un file job pending passa da `request_stop`; approvazione pending→queued invariata. |
| `jobs.initialize`, migrazione legacy | Riguarda marker `argv='[]'`; il producer file corrente usa `argv='null'`. Un marker file incoerente non riceve un permesso. |
| `jobs.operator`, register/remove | I nomi registrabili seguono `NAME`, che esclude `@file-v2`. |
| `vincula_capabilities.revoke` | Gli identificativi validi sono `namespace.name`, disgiunti dal marker file. |
| `direct_execution.set_enabled` | Cancella soltanto righe prodotte nel ledger dei processi diretti `@process-v1`/`@process-v2`. Un ledger incoerente fallisce senza emettere permessi file. |
| `jobs.set_mode` | queued→pending non è una transizione Stop protetta. |
| `jobs.claim_jobs` | queued→running e queued→failed conservano le verifiche e la finalizzazione esistenti. |
| `jobs.run_one` | La finalizzazione running/stopping→terminale conserva gli hook e i riscontri di cleanup esistenti. |
| Recupero del worker e delle claim | running/stopping→unconfirmed non riceve né richiede un permesso Stop. |

L'audit include gli `UPDATE` parametrizzati, non soltanto quelli con lo stato scritto nel testo SQL.

## Verifica

`agent/test_file_stop_compatibility.py` crea endpoint, prenotazione e job con le API reali in un ROOT temporaneo. Nessun worker, programma, servizio o PC operativo viene avviato da questi test. Gli stati running di questa suite sono simulati esplicitamente nel database.

La funzione originale `request_stop` condivisa dalle due revisioni è congelata nel test con SHA256 `b9f65144fd541eed9bfcc638f03135f695f139cba11fdbf0ea318fc750001fb5`: questa regressione deterministica viene eseguita anche nei checkout superficiali. Se entrambe le revisioni sono disponibili in Git, due test aggiuntivi caricano anche i moduli originali completi prima di creare il nuovo ROOT e confrontano la funzione congelata con i byte originali. In caso contrario vengono saltati soltanto quei due test storici. Nessuna inizializzazione vecchia è consentita.

Le regressioni verificano tutte le righe invariate dopo uno stop vecchio rifiutato, endpoint già fermo, permessi per job/transizione sbagliati, consumo una sola volta, rollback anche dopo un errore della finalizzazione, scadenza nel vero percorso `run_one` prima del lancio, rifiuto di un file job pending e Start/Replay/Read/Stop legacy registrati e nativi. La suite nativa separata controlla i processi reali nel proprio namespace di test.
