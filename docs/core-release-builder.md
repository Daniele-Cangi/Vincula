# Creare un pacchetto Core verificabile

Il builder pubblico legge gli oggetti di un commit Git. Non include modifiche
del working tree, test o link simbolici. Copia i moduli Core, i requisiti Python
e le licenze, oltre al solo `outputs/Windows Dock/windows_ssh.py` necessario
alla chiusura del server MCP (senza GUI, chiavi o runner C#); verifica gli hash e pubblica una nuova directory senza sostituire
una destinazione esistente.

Git viene risolto a un percorso assoluto dalle directory assolute del PATH
dell'operatore, escludendo la directory corrente e il repository sorgente.
Un `git`/`git.exe` inserito nel repository o una voce relativa del PATH non
diventano il programma che legge gli oggetti. Il PATH esterno resta una scelta
dell'operatore: il builder non autentica un'installazione Git compromessa.

```bash
python3 -B tools/build_core_release.py --revision COMMIT --destination /percorso/nuova-release
```

`COMMIT` deve identificare la revisione scelta dall'operatore. Il risultato
riporta il commit completo e i due pin da passare ai componenti esistenti:

- `artifact_sha256`: hash dei byte originali del manifest, usato da Discovery;
- `service_manifest_sha256`: hash della serializzazione canonica legacy, usato
  dall'installer Linux.

Per questi pacchetti i due valori coincidono: `_release-manifest.json` viene
scritto con `json.dumps(..., indent=2)` senza newline finale. Un pacchetto
prodotto diversamente può avere due pin differenti; non bisogna sostituire
l'uno con l'altro senza verificare il manifest originale.

Il builder non installa dipendenze, servizi o chiavi e non autorizza il rilascio.
Il pin deve essere approvato attraverso il flusso dell'operatore/Discovery e
l'installatore deve riverificare la propria copia prima di usarla. La creazione
del pacchetto non modifica i runtime attivi.
