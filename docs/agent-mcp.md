# Scoperta e stato dei nodi via MCP

Per scoprire i nodi e leggerne lo stato, Vincula espone due strumenti in sola lettura. Il client MCP avvia
`agent/server.py` sul proprio PC tramite standard input e output. Il server
legge lo stato locale sul posto e raggiunge l’altro PC con OpenSSH sul
collegamento Ethernet. La sessione MCP usa i permessi dell’account che
la avvia.

## Configurazione

Per un controller Linux con pacchetto Core verificato e catalogo già valido,
usare [prepare-sdk e il launcher stabile mcp-serve](controller-sdk.md).
Le istruzioni da checkout seguenti restano disponibili come alternativa.

Usa un checkout del repository sul PC da cui parte l’agente, con Python
3.10 o successivo e la [configurazione SSH di Vincula](../README.md#configurazione)
già funzionante. Per aggiungere altre macchine Linux o Windows, consulta
la [configurazione del registro dei nodi](registro-nodi.md).

- Su Ubuntu il server riusa l’identità e il file delle chiavi host
  verificato di Windows Dock. Se la chiave è protetta da passphrase,
  caricala nell’agente SSH e passa `SSH_AUTH_SOCK` nell’ambiente del
  server MCP se il client filtra le variabili ereditate. Se hai configurato
  variabili `VINCULA_*` per Windows Dock, passa anche quelle al server.
- Su Windows il server usa OpenSSH e l’alias `linux-dock` nel file
  `%LOCALAPPDATA%\Linux Dock\ssh_config`. Sul PC Ubuntu remoto deve essere
  disponibile `python3` (3.10 o successivo) per leggere lo stato.

Su Ubuntu, dalla radice del repository:

```sh
python3 -m venv work/vincula-mcp
work/vincula-mcp/bin/python -m pip install -r agent/requirements.txt
work/vincula-mcp/bin/python -B agent/check.py
```

Su Windows, da PowerShell nella radice del repository:

```powershell
py -3 -m venv work\vincula-mcp
.\work\vincula-mcp\Scripts\python.exe -m pip install -r agent\requirements.txt
.\work\vincula-mcp\Scripts\python.exe -B agent\check.py
```

Nel client MCP configura come comando il percorso assoluto del Python
dell’ambiente virtuale e come argomenti `-B` seguito dal percorso assoluto di
`agent/server.py`. Usa il trasporto `stdio`. Il flag evita la creazione di cache
Python nella release: è necessario per mantenere invariato un albero sorgente
verificato dal servizio Core.

Il [collaudo del runtime installato sui tre PC](collaudo-core27-installato.md)
riporta le verifiche di Ubuntu, Windows e Kali e distingue le primitive provate
dalle policy file/copia ancora da attivare.

Per avviare, ritrovare e fermare programmi consulta la [guida ai lavori autorizzati](lavori-mcp.md).
Per scoprire i comandi presenti sul nodo e inviarli uno alla volta consulta la
[guida alle sessioni interattive](sessioni-mcp.md).
Per sfogliare, leggere e trasferire contenuti consulta la [guida ai file](file-mcp.md).
Per rendere disponibili nuove operazioni ai client MCP, consulta la
[guida alle capacità esterne](capacita-mcp.md).

## Strumenti di stato

| Strumento | Risultato |
| --- | --- |
| `list_nodes` | I nodi registrati con ID, alias, famiglia del sistema operativo e stato di raggiungibilità. |
| `get_node_status` | Accetta `node_id` e restituisce lo stesso identificatore, il ruolo locale o remoto e le metriche del nodo scelto. |

Entrambi riportano `available` quando la lettura riesce, `not_configured`
quando mancano i file SSH richiesti per il peer e `unavailable` quando
la lettura fallisce. Un errore sul peer lascia disponibile lo stato del
nodo locale. Un nodo indisponibile ha `metrics: null`. Puoi indicare
l’identificativo o un alias registrato.

Le metriche comprendono il sistema operativo, la versione o il numero di
build, il tempo di attività in secondi, l’uso della CPU in percentuale
quando disponibile e la memoria fisica in byte. Il campo della memoria
disponibile usa `MemAvailable` su Ubuntu e `FreePhysicalMemory` su Windows.

`agent/check.py` apre una vera sessione MCP, scopre i nodi configurati e
valida lo stato di ciascuno. Ripete la prova con un ambiente temporaneo
privo dei file SSH del peer per controllare che il nodo locale rimanga
consultabile.

### Android associato tramite un altro nodo

`list_nodes` include gli Android esposti da un controller Mobile autorizzato
sulla rete Core. L'UUID identifica il telefono da ogni origine. Il profilo
salvato di Vincula MCP rimane il solo punto d'ingresso. Un gateway precedente
che ignora le richieste Mobile lascia disponibili gli altri nodi e strumenti.

Per un Android usa `discover_capabilities` e passa un UUID di lavoro e la
scadenza Unix a `submit_mobile_job`. Il consenso del telefono determina se il
lavoro parte in Full o attende approvazione in Ask. `read_mobile_job` recupera
la stessa ricevuta e, per la fotocamera, il JPEG come contenuto immagine MCP.
`cancel_mobile_job` annulla una richiesta ancora pendente. Se due controller
dichiarano lo stesso UUID, l'esecuzione rimane sospesa fino alla risoluzione.

Il proprietario del PC che ospita i servizi Mobile espone i profili già
associati tramite il file privato `mobile-controllers.json` accanto a
`jobs.sqlite3`. Il file ha versione 1 e un elenco `controllers` di oggetti
con `node_id`, `label`, `python`, `state` e `profile`. I tre percorsi sono
locali al controller e indicano l'interprete dell'adattatore Mobile, lo stato
della coda e il profilo Discovery D9. Il file è gestito sul controller. Gli
agenti usano solo l'identità Android e i parametri tipizzati del lavoro.
