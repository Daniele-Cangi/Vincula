# Core Professional e Discovery

La CLI locale del Core usa Discovery 0.13 o successivo, installato
nell'ambiente Python indicato con `--discovery-python`. Il percorso
`--controller-state` identifica il profilo Discovery del controller.

- `pair-start`, `pair-status` e `pair-cancel` gestiscono la sessione.
  `pair-window` mostra il QR D9 con Tk e le dipendenze facoltative in
  `agent/requirements-professional.txt`. Il codice temporaneo rimane
  nell'interfaccia durante l'attesa.
- `sync --mirror PERCORSO` mantiene un database SQLite dedicato e
  riconcilia gli eventi con lo stato corrente. Gli endpoint Discovery
  rappresentano la presenza del nodo. Le rotte di esecuzione sono
  gestite dal Core.
- `runtime-prepare` e `runtime-authorize` controllano l'hash approvato
  del manifest `_release-manifest.json` nella directory `--release-dir`. Per ripetere una richiesta dopo la perdita
  della risposta si riusa lo stesso UUID di operazione. La ricevuta
  riguarda l'autorizzazione. L'installazione richiede la procedura
  Core e il consenso del proprietario.

Prima di richiedere l'autorizzazione, il Core verifica anche ciascun file
elencato in `files` nel manifest, usando il suo `sha256`. Rifiuta percorsi
non canonici, link, reparse point e chiavi JSON duplicate. Un manifest valido
con un payload modificato non arriva alla chiamata Discovery. Il controllo
non installa né avvia il contenuto: l'installatore dovrà verificare nuovamente
la copia preparata prima della pubblicazione, usando solo i file elencati.

## Aggiungi un nodo da Windows

Dal pacchetto Core verificato, con il runtime Python preparato e un
controller Discovery attivo, apri **Aggiungi nodo → Associa un nodo
Professional** nell’app Windows. Seleziona la rete del nuovo computer
e scegli un nuovo file di ticket su un volume che supporta permessi privati.
Il file è riservato al proprietario e la sessione dura al massimo tre minuti.
Lascia aperta la finestra e consegna il ticket al proprietario del ricevente.

Su Ubuntu il proprietario usa **Aggiungi nodo → Associa questo PC**.
Verifica l’identità del controller prima di premere **Associa con accesso
Full**. Su un ricevente Linux senza interfaccia grafica usa l’equivalente
[`vincula-core join`](core-debian-package.md#associa-il-ricevente-professional).

L’app Windows usa il catalogo selezionato e conserva nella configurazione
privata una sola identità SSH Ed25519 per UUID locale. La crea al primo
utilizzo. Per impostazione iniziale usa la configurazione Discovery del
proprietario. Un’installazione con percorsi personalizzati può fornire
`VINCULA_DISCOVERY_STATE` e `VINCULA_DISCOVERY_PYTHON` all’app una volta.
Il ricevente usa lo stesso rilascio Core approvato. Le sessioni MCP che
usano questo catalogo vedono il nodo appena è verificato e pubblicato.

Chiudere la finestra durante l’attesa rende inutilizzabile il ticket locale.
Se il ricevente ha già inviato i dati, il controller porta a termine la
verifica e mostra l’esito. I due profili Ask e Full restano selezionabili
nei flussi generici di configurazione.

## Collaudo isolato

Dalla radice del Core, usando il Python in cui Discovery è installato:

```text
python -m unittest discover -s agent -p test_professional.py
python tools/check_professional_discovery.py --discovery-python PERCORSO_PYTHON
```

La prova avvia un controller effimero su loopback, associa un nodo
mediante DNS-SD, aggiorna il suo indirizzo mantenendo lo UUID, ripete
un consumo di provisioning e propaga la revoca al mirror. Usa un
manifesto sintetico, un catalogo sentinella e file di stato
temporanei. Il test copre l'autorizzazione del runtime. L'installazione
del servizio, la scansione del QR con Mobile e la prova su rete fisica
appartengono alle fasi di collaudo successive.
