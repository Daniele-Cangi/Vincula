# Configurare l’accesso sul proprietario del nodo

`agent/node_owner.py` applica localmente il profilo di accesso a un Core già
installato. Completa la fase del proprietario separata dal piano di registrazione
dell’origine: non è ancora un bootstrap unificato dei computer.

La CLI usa l’account proprietario del Core, un catalogo Core locale esplicito e
il database esistente. Il risultato mantiene `ready: false`: qualificazione del
worker, profilo del controller autonomo e Desktop sono fasi distinte. I privilegi
del sistema operativo rimangono quelli dell’account configurato.

## Preparare il piano locale

Il comando `plan` legge un oggetto JSON UTF-8 soltanto da stdin. Il limite è
260 KiB; campi duplicati e numeri non finiti vengono rifiutati. Le stringhe JSON
non vengono reinterpretate come altri oggetti o booleani. `--request -` è un
alias esplicito dello stesso ingresso; qualsiasi nome di file passato a questa
opzione viene rifiutato prima di leggere l’ingresso o accedere al Core.

L’operatore sceglie la sorgente dei byte con redirezione o pipe. La CLI non apre
un file di richiesta scelto da argomenti generati dall’agente. Questo riguarda
soltanto il canale della richiesta: profilo Full e grant espliciti mantengono la
loro autorità, anche su directory esterne alla directory di lavoro.

La richiesta contiene esattamente:

```json
{
  "node_id": "3b5bcf40-1b1b-4e8c-a455-6df320c6bd9a",
  "profile": "full",
  "authorized_roots": [
    {"alias": "work", "path": "/srv/vincula/work", "writable": true}
  ],
  "file_access": true,
  "copy_metadata": true,
  "endpoint_binding": true
}
```

Sostituire UUID e percorsi con quelli del nodo destinatario. Le directory da
autorizzare devono già esistere. Su Windows una root può essere, per esempio,
`C:\\Vincula\\Work`. Gli esempi di UUID e percorsi sono illustrativi.

| Campo | Significato |
| --- | --- |
| `profile` | `ask` richiede approvazione per i nuovi lavori; `full` li preautorizza. Entrambi abilitano l’esecuzione nativa. |
| `authorized_roots` | Grant espliciti dei file, al massimo 32. Un grant identico viene conservato; un alias già associato a un grant diverso viene rifiutato. |
| `file_access` | Opt-in dei file grandi, protocollo 2. L’accesso file legacy dipende già dai grant, separatamente da questo flag. |
| `copy_metadata` | Opt-in dei metadati di copia. |
| `endpoint_binding` | Opt-in del binding sui destinatari. |

Su Linux, da una copia completa del codice:

```bash
umask 077
python3 -I -B agent/node_owner.py plan \
  --catalog /percorso/locale/core/nodes.json \
  < owner-request.json > owner-plan.json
```

`--catalog` è sempre richiesto e deve indicare il catalogo di servizio di questo
nodo, con UUID locale corretto e senza rotte legacy. `--state-root` permette di
selezionare esplicitamente un Core esistente; altrimenti si usa `jobs.ROOT`
dell’account corrente. Nessuno dei due percorsi viene creato o inizializzato.

Su Windows, con un interprete che dispone delle dipendenze Core, questo esempio
funziona in Windows PowerShell 5.1 e PowerShell 7. La codifica UTF-8 della pipe è
esplicita perché quella predefinita di PowerShell 5.1 può alterare i caratteri
non ASCII. Le impostazioni precedenti vengono ripristinate alla fine:

```powershell
$vinculaPreviousPipeEncoding = $OutputEncoding
$vinculaPreviousInputEncoding = [Console]::InputEncoding
$vinculaPreviousOutputEncoding = [Console]::OutputEncoding
try {
  $vinculaUtf8 = New-Object System.Text.UTF8Encoding($false)
  $OutputEncoding = $vinculaUtf8
  [Console]::InputEncoding = $vinculaUtf8
  [Console]::OutputEncoding = $vinculaUtf8
  Get-Content -Raw -Encoding UTF8 -LiteralPath '.\owner-request.json' |
    py -3 -I -B .\agent\node_owner.py plan `
      --catalog 'C:\percorso\locale\Core\nodes.json' |
    Set-Content -Encoding UTF8 -LiteralPath '.\owner-plan.json'
  $vinculaPlanExitCode = $LASTEXITCODE
} finally {
  $OutputEncoding = $vinculaPreviousPipeEncoding
  [Console]::InputEncoding = $vinculaPreviousInputEncoding
  [Console]::OutputEncoding = $vinculaPreviousOutputEncoding
}
```

Verificare `$vinculaPlanExitCode` e `ok` nel documento prima di proseguire.

Il piano conserva un UUID dell’operazione generato una sola volta, identità
native degli oggetti, stato del database, revisioni delle policy, grant e
digest SHA-256. Il passaggio da Full ad Ask elenca anche le richieste in coda
che tornano pendenti e i consensi automatici invalidati dal setter esistente.
Full non promuove retroattivamente i lavori pendenti.

I campi nativi `dev` e `ino` di filesystem sono stringhe decimali: anche gli ID
Windows oltre 2^53 o 64 bit devono attraversare GUI e client JSON senza essere
convertiti o arrotondati come numeri. I budget e i valori SQL mantengono i tipi
numerici originali.

Il documento include percorsi e metadati locali: conservarlo in una directory
privata. Non è un invito pubblico e non contiene chiavi o credenziali SSH.

## Applicare il piano verificato

Dopo aver esaminato `owner-plan.json`, costruire l’oggetto di applicazione senza
modificare il piano o ricalcolarne il digest:

```python
import json
from pathlib import Path
result = json.loads(Path("owner-plan.json").read_text(encoding="utf-8-sig"))
if not result.get("ok"):
    raise SystemExit(result)
request = {"plan": result["plan"], "expected_plan_sha256": result["plan_sha256"]}
Path("owner-apply.json").write_text(json.dumps(request), encoding="utf-8")
```

```bash
python3 -I -B agent/node_owner.py apply \
  --catalog /percorso/locale/core/nodes.json \
  < owner-apply.json
```

In PowerShell usare lo stesso blocco UTF-8 precedente, sostituendo il file di
ingresso con `owner-apply.json`, l’azione con `apply` e il file di uscita con
`owner-result.json`. Conservare anche il relativo `$LASTEXITCODE`.

Usare gli stessi `--catalog` e, se selezionato, `--state-root` del piano. Le
revisioni e gli effetti vengono ricontrollati prima dell’unica transazione DB.
La procedura non sostituisce grant esistenti, non ritira processi e rifiuta
prenotazioni o attività I/O ancora aperte. Un errore durante gli aggiornamenti
DB annulla gli effetti della transazione; osservazioni del filesystem non sono
una transazione fra più file e richiedono percorsi sotto controllo dell’operatore.

Se la conferma viene persa, ispezionare lo stato con un nuovo `plan`. Il piano
precedente può essere diventato obsoleto e viene rifiutato; la CLI non ritenta
automaticamente un `apply` incerto.

## Risposte e fasi residue

Una risposta riuscita usa `ok: true`; `state` vale `planned` oppure `applied`.
`owner_configuration_applied: true` certifica l’aggiornamento delle policy, non
un worker pronto. Le fasi residue distinguono profilo del controller non scritto,
I/O autonomo non abilitato, worker non attestato, Desktop e diritti OS.

Gli errori restituiscono `ok: false` con `error.code` e messaggio:

| Codice | Azione |
| --- | --- |
| `conflict` | Ispezionare un piano nuovo: digest, oggetti, policy o effetti sono cambiati. |
| `precondition` | Preparare il Core/catalogo o completare le attività locali indicate. |
| `invalid_request` | Correggere argomenti o schema JSON. |
| `io_error` | Ispezionare l’accesso al filesystem o al database prima di un altro apply. |

Il codice di uscita è `0` per una risposta riuscita e `1` per un errore JSON.
Il comando `--help` mantiene il normale aiuto testuale della CLI.
