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
