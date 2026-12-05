# Vincula Professional con Mobile

Lo ZIP riunisce il runtime Core in Python, la finestra QR, il wheel Discovery,
l’adattatore Mobile e l’APK Android. Contiene un manifest con la revisione
dei due repository e lo SHA-256 di ogni file. La build debug è destinata al
collaudo. Per distribuire l’app a utenti finali occorre un APK firmato con la
chiave di release ufficiale.

Il Core espone il flusso Professional e gli strumenti Mobile tramite
`vincula.py`. Gli script e gli asset delle applicazioni desktop Vincula
sono inclusi nella cartella `outputs`.

La directory `core` contiene il rilascio Core associabile ai ricevitori
Linux. Il suo manifest è identico a quello del pacchetto Debian costruito
dallo stesso commit. Il manifest alla radice elenca i payload dello ZIP.

## Prima configurazione

1. Verifica lo SHA-256 dello ZIP rispetto al valore consegnato tramite il
   canale di distribuzione. Estrai l’archivio in una cartella dedicata.
2. Esegui `python vincula.py setup` con Python 3.11 o successivo.
   Il comando prepara `.venv` nella cartella estratta. Le dipendenze Python
   di terze parti si scaricano durante questa fase. Su Ubuntu la finestra
   QR richiede Tk per l’interprete utilizzato.
3. Installa `android/Vincula-Mobile.apk` su un Android autorizzato alla prova.
4. Collega computer e telefono alla stessa rete autorizzata. Sul computer
   esegui `python vincula.py mobile --profile ./prova session`.
   Quando appaiono più schede, ripeti con `--interface "NOME SCHEDA"`.
5. In **Nodo → Collegamento** tocca **Scansiona QR di associazione**.
   Inquadra il QR mostrato sul computer. Quando compare l’esito, chiudi la
   finestra del QR. La console riporta UUID, presenza e avvio del servizio lavori.

La sessione mantiene attivi Discovery e l’adattatore con lo stesso profilo
autenticato. Scade dopo 15 minuti per impostazione iniziale. Il database lavori
è separato da credenziali e associazioni. Per riusare l’identità, avvia una nuova
sessione con `--node UUID`. Ogni sessione gestisce un solo telefono.

## Primo lavoro

Usa **Permessi → Attiva Full** per abilitare sul telefono le capacità desiderate.
Android può chiedere autorizzazioni specifiche. In un secondo terminale:

```text
python vincula.py mobile --profile ./prova describe --node UUID
python vincula.py mobile --profile ./prova submit --node UUID --capability compute.sha256
python vincula.py mobile --profile ./prova read --node UUID --job UUID_LAVORO
```

In **Attività**, il telefono mostra la fase del lavoro e le misure effettivamente
disponibili. Le coordinate GPS e il JPEG non vengono conservati dalla vista.
Il risultato del lavoro si legge dal computer autorizzato con `read`.
Un client MCP può avviare `python vincula.py mobile --profile ./prova mcp --node UUID`
via stdio per usare le stesse operazioni tipizzate. Il server Mobile usa solo
quel profilo e il nodo selezionato.

Per arrestare la sessione usa Ctrl+C nella sua console. Il pacchetto
mantiene le sue configurazioni nella cartella estratta e nel profilo scelto.
