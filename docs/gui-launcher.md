# Avvio dell’interfaccia Desktop

Il modello del launcher GUI è [`tools/gui_launcher.py`](../tools/gui_launcher.py).
Il confezionamento lo copia senza modifiche come `launch.py` nella radice di
una versione GUI. Non installa il Core né modifica credenziali o permessi Ask/Full.

La versione conserva `launch.json`, `gui-manifest.json`, i sorgenti GUI e i
componenti Desktop corrispondenti. Il nome della directory è lo SHA-256 dei byte
di `gui-manifest.json`; il manifest deve includere l’hash di `launch.py` e degli
altri file previsti dal pacchetto. Il launcher verifica anche il binario nativo,
la versione e i file del supporto Desktop e la selezione del catalogo.

Per aggiornare un launcher si pubblica una nuova directory di versione e si
aggiorna il collegamento al nuovo `launch.py`, conservando il collegamento
precedente per il recupero. Non si modifica il pacchetto esistente in posizione
e non si riavviano il Core o i componenti di condivisione.

## Windows

Il collegamento usa `pythonw.exe -I -B "<VersionRoot>\launch.py"`. La modalità
precedente di riconnessione automatica deve restare disabilitata
(`AutoConnectInput`, DWORD, valore `0`).

Dopo la verifica degli hash, il launcher passa il controllo all’eseguibile
Windows. Il programma nativo gestisce l’istanza unica: se una finestra è già
aperta o ridotta a icona, la riporta in primo piano. Il launcher non deve
bloccare questo passaggio interrogando prima il mutex dell’applicazione.

Il pacchetto della GUI può aggiornare il controller in primo piano
`agent/desktop_app.py` tramite un hash nel manifest della GUI. Il launcher
verifica separatamente la copia installata secondo il manifest del supporto.
Gli altri file di supporto devono corrispondere in entrambe le copie.

Gli errori del launcher producono un codice JSON e una finestra di errore
visibile anche con `pythonw.exe`, che normalmente non mostra una console.
Il messaggio contiene un codice fisso, senza percorsi o dettagli di credenziali.

## Linux

Resta il controllo del proprietario DBus `local.windowsdock.Console` prima
dell’avvio GTK. Questa correzione non cambia il comportamento dell’istanza unica
su Linux.

## Verifica

```bash
python -B -m unittest discover -s tools -p 'test_gui_launcher.py' -v
```

I test verificano delega Windows, vincoli d’integrità, avvio automatico
disabilitato, diagnostica senza console e comportamento Linux in fixture isolate.
Sul PC Windows il collaudo operativo deve inoltre ridurre a icona la finestra,
avviare il collegamento effettivo e confermare che la stessa finestra ritorni
visibile senza creare una seconda istanza persistente.
