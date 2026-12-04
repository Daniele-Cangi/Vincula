# Core27 installato: 40 strumenti MCP e nove direzioni native

Il 2 dicembre 2026 i nodi **U** (Ubuntu), **W** (Windows) e **K** (Kali Linux)
hanno completato l'aggiornamento del Core al commit main
[`e9cd6a351425de7bab5abeb2af55a7b657c942da`](https://github.com/Daniele-Cangi/Vincula/commit/e9cd6a351425de7bab5abeb2af55a7b657c942da).
La sorgente completa è stata verificata contro i **319 file del manifest**,
con SHA256 `41917af2b6c224f53253a2b40e70673207994d665728cf7e206f065b14bbeac2`.
Ogni nodo conserva **27 helper**: tre aggiornati, 24 con identità native e
protezioni preservate. I risultati sanitizzati sono nella
[ricevuta strutturata](collaudi/2026-12-02-core27-mcp40.json).

## Client installati ed esecuzione reale

I profili MCP salvati usano i rispettivi interpreti SDK esistenti. È cambiato
soltanto l'ultimo argomento che seleziona il server della nuova sorgente;
comando, altri argomenti, ambiente e altre configurazioni TOML sono preservati.
Client SDK nuovi, avviati da ciascun profilo reale, espongono **40 strumenti** e
vedono tutti e tre i nodi disponibili, con identità originali, accesso Full,
esecuzione nativa abilitata e attestazioni fresche. Il binding Codex già aperto
osservato conserva **39 strumenti**: aggiornare un profilo salvato non cambia
una connessione attiva. Le nuove sessioni qualificate hanno 40 strumenti; i
client esistenti acquisiscono il cambiamento al normale refresh, senza
riavvii forzati o interruzioni degli altri agenti.

| Origine → destinazione | U | W | K |
| --- | --- | --- | --- |
| U | pass, uscita 7 | pass, uscita 7 | pass, uscita 7 |
| W | pass, uscita 7 | pass, uscita 7 | pass, uscita 7 |
| K | pass, uscita 7 | pass, uscita 7 | pass, uscita 7 |

Le **nove coppie** hanno eseguito programmi nativi con argv liberi, senza
registrare programmi: Python sui destinatari Linux e PowerShell su W. Ogni
prova ha usato una propria identità di lavoro, un marker stdout univoco,
risorse dichiarate di 1000 CPU millis e 33.554.432 byte di memoria, timeout di
30 secondi e uscita intenzionale **7**. Sono stati verificati stato originale
del destinatario, risultato, marker e seconda lettura dopo la conclusione.
Le prove sono state sequenziali. Le ricevute hanno conservato gli identificativi
prima dell'invio; tutti i processi SDK delle prove riuscite sono terminati con
uscita **0**, senza lavori incerti o processi di verifica pendenti.

Una prima sessione K → W si è fermata, con uscita SDK 1, su un prerequisito di
identità, Full, abilitazione nativa o freschezza **prima di inviare lavori**.
La ricevuta originale attesta zero lavori inviati, ma non registrava quale
nodo o campo avesse fallito quel controllo. Una successiva verifica in sola
lettura ha osservato tutti e tre i nodi validi. È stata poi autorizzata una
sola nuova prova K → W, riuscita, con ricevute e diagnostica dei prerequisiti
salvate prima del controllo. Il primo esito resta conservato: non è un retry
automatico e non permette di attribuire il problema a una rete o interfaccia
specifica.

## Chiusura dell'aggiornamento e ambito delle prove

La chiusura del rollout è stata verificata separatamente dalle prove native,
**prima** di aggiungere questi nuovi lavori alla cronologia. Sono state
controllate 48 tabelle durevoli per nodo e la conservazione dello schema,
delle policy, delle identità, dei 27 helper e delle loro protezioni. Su W e K
i digest di tutte le 48 tabelle coincidono con le baseline originali. Su K
sono stati confrontati anche i 57 oggetti dello schema. Alla chiusura non
restavano gate di manutenzione né claim trattenuti. Le nove prove successive
aggiungono legittimamente lavori e log: il confronto di chiusura non dichiara
il database immutato dopo i test.

Su U è documentata una precisa eccezione: la sola osservazione dell'ambiente
di avvio del worker è cambiata, con un postimage esatto verificato sul
successore già registrato e coerente con il manager rimasto invariato. Le
altre **47 tabelle**, policy e schema risultano preservati, insieme alle
identità e protezioni di Root, database, lock e 24 helper invariati. I tre
helper pubblicati corrispondono alle postimage autorizzate. L'aggiornamento
originale aveva già avviato il successore, ma si era concluso con uscita 1 lasciando i propri gate. Una riconciliazione
autorizzata ha eliminato soltanto i **dieci gate di quell'operazione**, usando
una ricevuta derivata in memoria per il solo postimage dell'ambiente. Le
ricevute originali restano immutate; non sono stati ripetuti pubblicazione,
avvio o arresto, né adottato il processo corrente come nuova autorità di
controllo. Non è stata introdotta un'esclusione generale di questa tabella
dalle verifiche.

Su W un tentativo precedente si era fermato sul controllo ACL **prima del
drain**. Tre DACL sono state corrette entro un ambito esplicitamente
qualificato; solo dopo è stata eseguita una nuova operazione riuscita. Non
sono state eseguite operazioni di modifica su chiavi o credenziali. Il
postproof conserva identità e
protezioni di Root/database e verifica la conservazione delle ACL approvate
per la nuova operazione, entro il solo ambito delle tre DACL approvate.

Le cronologie e i pensionamenti delle quattro famiglie di attestazioni sono
preservati. Le capability fresche supportate dal successore sono quattro su
U e K, tre su W; non viene attribuita a W una capability autonoma di copia
I/O non supportata. Le operazioni private hanno conservato ricevute e backup
del proprietario. Il confronto delle policy e del catalogo non costituisce
un'attestazione byte per byte di file esterni di credenziali privi di baseline.

Su K l'identità di nascita del processo successore non era serializzata nella
ricevuta storica. Il proprietario aveva verificato il proprio processo fino
alla conclusione; l'osservazione successiva del processo corrente resta una
verifica in sola lettura, coerente con la generazione completata, e non crea
nuova autorità di controllo o una comparazione storica inventata.

## Qualifiche ancora distinte

Questo rollout usa il Core main indicato sopra. Il bootstrap opzionale dello
SDK controller candidato nella [PR #50](https://github.com/Daniele-Cangi/Vincula/pull/50)
è un incremento separato e non è stato installato da queste operazioni.
L'onboarding automatico completo dei nodi resta da completare.

Non sono stati riavviati sistemi operativi o applicazioni per questo collaudo.
U conserva il servizio utente; W conserva il task **Interactive/Limited**:
l'avvio del controller senza login resta una qualifica distinta. K conserva il
servizio di sistema; questa sessione non ripete la prova dopo avvio a freddo
con la nuova identità in uscita. La tabella di
[supporto e avvio](../README.md#platform-support-and-validation) mantiene questi
limiti.

Le prove qui riportate non attestano il ricaricamento dei client già aperti,
il Desktop corrente, trasferimenti o nuovi benchmark. I relativi collaudi
precedenti restano separati: [Desktop](desktop-multinode-implementation.md),
[file](collaudo-file-sei-direzioni.md),
[Stop e ripresa](collaudo-stop-windows-ripresa-kali.md),
[benchmark](collaudo-benchmark-nativo.md) e
[avvio headless](collaudo-core-headless.md).
