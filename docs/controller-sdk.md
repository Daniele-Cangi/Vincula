# SDK MCP locale del controller Linux

Un'origine che usa un pacchetto Core verificato può preparare le dipendenze
MCP per il proprio account, senza installazioni Python globali. Il ricevente
puro non richiede SDK, client agente o chiavi SSH in uscita. Serve un catalogo
Core già valido, privato del proprietario, con UUID locale Linux: non occorrono
worker, database, servizio o un nuovo intento `linux_install` sull'origine.

Il pacchetto raccomanda `python3-venv`, prerequisito esplicito per questo ruolo;
servono Python >=3.10 e accesso alle dipendenze Python approvate. Se l'OS non
fornisce venv, il comando fallisce conservando l'intento. Non esegue apt, sudo,
installazioni globali o registrazioni di programmi.

Dopo l'installazione autorizzata del pacchetto, dall'account dell'origine:

```sh
vincula-core prepare-sdk
# Facoltativo: --catalog /percorso/assoluto/nodes.json --python /usr/bin/python3
```

Il catalogo predefinito è `~/.config/vincula/nodes.json`. Il comando valida il
catalogo e non ne modifica identità, rotte o autorizzazioni. Non configura SSH,
non cambia Ask/Full e non prepara helper del ricevente. Il risultato
`sdk_ready: true` attesta solo dipendenze e ricevuta locale;
`stdio_verified: false` e `ssh_ready: false` restano distinti dai collaudi.

Configurare una volta il client agente su questa origine:

```json
{"mcpServers":{"vincula":{"command":"/usr/bin/vincula-core","args":["mcp-serve"]}}}
```

Non servono percorsi SDK per ogni destinazione. Il server rilegge il catalogo
esplicito a ogni operazione, quindi nuove rotte autorizzate possono apparire
nella stessa sessione. L'associazione Discovery, la configurazione autenticata
delle rotte SSH e l'autorizzazione del destinatario restano passaggi distinti.
Questo incremento non dichiara completato l'onboarding automatico dei peer.

## Stato privato e ripresa

`~/.local/share/vincula-controller` conserva intento e ricevuta di completamento.
L'intento lega proprietario, catalogo/UUID locale, sorgente e pin approvati,
hash dei requisiti, identità dell'interprete e nome casuale del venv versionato.
Storage e intento vengono pubblicati insieme con rename atomico senza
sostituzione; lo stesso vale per il venv vuoto e il suo marker proprietario.
Un arresto prima della pubblicazione lascia il percorso finale assente, mentre
dopo la pubblicazione la prova originale è già disponibile per la ripresa.
Il venv viene creato direttamente al percorso finale prima di pip, per mantenere
validi gli shebang degli script installati. La ricevuta conserva tutte le
versioni delle distribuzioni osservate, dopo import MCP/Pydantic e `pip check`.
Ogni subprocess SDK imposta `PIP_CONFIG_FILE` al dispositivo nullo OS: i file
`pip.conf` globali, utente e del venv non possono deviare le installazioni
fuori dallo SDK; `--isolated` da solo non disabilita tutte queste configurazioni.

Una ripetizione osserva uno SDK completato e non esegue installazioni o upgrade.
Un tentativo incompleto riprende soltanto il venv marcato dall'intento originale.
Se un arresto durante ensurepip lascia Python e `pyvenv.cfg` ma pip assente o
non caricabile, il retry verifica il venv e ripete il bootstrap allo stesso
percorso. Eventuali file pip, metadata pip e suoi script incompleti vengono
conservati in una quarantena privata interna prima del bootstrap: metadata
presenti della stessa versione non devono far saltare la riparazione. Le altre
distribuzioni restano intatte; uno SDK già completato non viene riparato.
Un ambiente estraneo viene rifiutato, senza cancellarlo o ripararlo. Un errore
non pubblica una ricevuta completa e restituisce `ready: false`. Non eliminare
l'intento per riparare un errore: esaminare le prove e correggere il prerequisito.
Non sono supportate migrazioni implicite di interprete, catalogo o dipendenze.

`mcp-serve` riverifica ogni volta il pacchetto OS corrente, la ricevuta SDK,
l'interprete e le versioni osservate; non installa dipendenze. Avvia l'esatto
Python del venv con `-I -B`, l'entrypoint del pacchetto corrente e il catalogo
registrato. stdout è riservato a MCP; gli errori di avvio vanno su stderr.
Un aggiornamento dei soli sorgenti può riusare lo SDK se i requisiti restano
identici, senza riscrivere la ricevuta. Requisiti o interprete diversi
richiedono un flusso di aggiornamento esplicito futuro.

Il payload contiene solo il modulo di trasporto Windows necessario al server,
non GUI, chiavi host, chiavi private o runner PowerShell esterni. Le rotte
esplicite del catalogo scelgono le credenziali autorizzate. Il collaudo di questo
incremento riguarda Linux; provider e installer Windows restano qualifiche separate.

## Verifica riproducibile

```sh
python3 -B -m unittest discover -s agent -p test_controller_sdk.py -v
# Per includere installazione reale offline e sessione MCP stdio:
VINCULA_TEST_WHEELHOUSE=/percorso/wheelhouse \
  python3 -B -m unittest discover -s agent -p test_controller_sdk.py -v
```

Le prove usano HOME, catalogo, repository Git e artefatti temporanei. Solo
l'acquisizione dipendenze è instradata al wheelhouse: SDK e protocollo MCP sono
reali. Un altro scenario prepara i 27 helper in HOME temporanee Full e Ask,
avvia un worker privato e verifica stdout/exit code, approvazione del digest
esatto e ripetizione SDK durante un lavoro già running senza cambiare UUID,
policy, catalogo o inode dei helper/database. Non vengono installati pacchetti
OS, servizi o configurazioni client.
