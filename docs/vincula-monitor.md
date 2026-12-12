# Vincula Monitor

Il primo checkpoint aggiunge una scheda di monitoraggio nella GUI Windows
del Lenovo. Un processo locale legge i riepiloghi `resources` già usati
dal Core, con un campione per nodo a intervalli di 15 secondi e al massimo
quattro letture in parallelo. Le pagine e Prometheus leggono lo stesso
campione, quindi aprire la scheda o chiedere lo storico non genera un'altra
connessione ai nodi.

La scheda mostra CPU aggregata, RAM, raggiungibilità, disponibilità e
freschezza del worker, stato dei job e slot prenotati. I conteggi dei job
sono istantanee. Una misura mancante o obsoleta non viene esportata come
zero. Lo scheduler mantiene le proprie osservazioni, soglie e decisioni.

La sezione CPU e memoria mostra gli indicatori di utilizzo per nodo.
Nello storico CPU, la mappa del carico confronta i nodi per intervallo
usando gli stessi campioni delle serie temporali. Le lacune dei campioni
restano vuote.

La scheda GPU mostra i dispositivi rilevati dal worker e la VRAM aggregata
quando il driver la espone per tutti i dispositivi rilevati. Un campo vuoto
indica che il worker non fornisce la misura. Il tempo di risposta del Core
include trasporto ed elaborazione della richiesta risorse. VRAM usata e
tempo di risposta sono disponibili anche nello storico per nodo.
La sezione Archiviazione mostra capacità e spazio libero del volume che
contiene il database Core. Lo storico può tracciare lo spazio utilizzato.
Il dato viaggia nella risposta risorse già usata dal Monitor. I worker
precedenti possono ometterlo. Il volume è letto dopo la transazione
del database e la misura non entra nelle decisioni di ammissione.

Per la rete, il Core legge i byte ricevuti e inviati e gli errori riportati
dalle interfacce hardware operative. Su Linux usa i contatori del kernel.
Su Windows usa la [tabella delle interfacce Win32](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-getiftable2).
Il collector ricava le velocità da due letture consecutive e le rende
disponibili nella scheda e nello storico. Le misure riguardano il traffico
complessivo del nodo. Un campione mancante, un cambio delle interfacce
osservate o una diminuzione dei contatori aggregati lascia vuoto
l'intervallo. Prometheus conserva serie per UUID del nodo.

La sezione Calcolo distribuito mostra i lavori in attesa, in esecuzione,
completati e falliti per nodo, oltre a slot, CPU e memoria prenotati.
Le prenotazioni sono dichiarazioni registrate dallo scheduler. L’utilizzo
effettivo delle risorse è mostrato nelle sezioni dedicate. Lo storico
può tracciare il numero di slot prenotati per nodo.
Il dettaglio del nodo mostra anche il sistema operativo, la freschezza
del campione, la disponibilità del worker e le modalità Ask o Full
osservate. Il pannello permette di consultare queste informazioni
senza cambiare le autorizzazioni.

## Preparazione del pacchetto Windows

Preparare localmente gli archivi upstream di [ECharts 6.1.0](https://www.npmjs.com/package/echarts/v/6.1.0),
[WebView2 SDK 1.0.4370.26](https://www.nuget.org/packages/Microsoft.Web.WebView2/1.0.4370.26)
e, per lo storico, [Prometheus 3.13.7 Windows amd64](https://prometheus.io/download/).
Lo script verifica le impronte, estrae solo i file del pacchetto Monitor e
conserva licenze e avvisi. La destinazione `monitor` deve essere nuova.
Usare il WebView2 Runtime già installato oppure il suo
[installer standalone](https://learn.microsoft.com/microsoft-edge/webview2/concepts/distribution).

```powershell
python tools/prepare_monitor_assets.py --echarts .\echarts-6.1.0.tgz --webview2 .\webview2.nupkg --prometheus .\prometheus-windows.zip --destination C:\Percorso\Vincula\monitor
```

Il percorso deve corrispondere al runtime della GUI. Eseguire il collector
come utente del Lenovo con il Python del Core che contiene l'SDK MCP e
le dipendenze del Core. Solo per lo storico serve anche il modulo Python
`bcrypt`, usato per proteggere l'API di Prometheus con una credenziale
locale. Per un'installazione offline, includerlo nell'ambiente Python
prima della distribuzione.

```powershell
<python-core> -I -B agent\vincula_monitor.py --core-agent <agent-del-core-installato> --assets monitor --history
```

Il collector è separato dalla GUI: può essere avviato da un'attività
Windows dell'utente dopo l'accesso e continua mentre la scheda è chiusa.
Fermando l'attività Windows, il collector chiude l'endpoint locale
e arresta il suo processo Prometheus.
Per predisporre l'attività Windows del solo utente Lenovo:

```powershell
tools\install_monitor_task.ps1 -Python <python-core> -CoreAgent <agent-del-core-installato> -Runtime <radice-Vincula> -History
```

La GUI legge l'endpoint dal profilo privato dell'utente e mostra i dati
quando si apre «Monitoraggio». Il collector pubblica l'endpoint e un
token sul profilo privato `%LOCALAPPDATA%\Vincula-Monitor`. HTTP e
Prometheus ascoltano su `127.0.0.1`. I grafici usano asset locali e
interrogazioni PromQL predefinite. Prometheus conserva fino a 15 giorni
con un limite iniziale di 512 MB per i blocchi. Intervallo, porta locale
di Prometheus e limite disco sono parametri del collector.

Omettendo `--history` rimane disponibile lo stato corrente. Se
Prometheus termina, il collector continua a osservare il Core e la GUI
segnala che lo storico è indisponibile. Il servizio di raccolta non
interviene sui job, sulle autorizzazioni Ask/Full o sulla configurazione
dei nodi remoti.

## Collaudo del checkpoint

Sul Lenovo la scheda ha caricato Apache ECharts e mostrato tre nodi
nel WebView2 della sessione Windows. L'API ha restituito campioni recenti
per ASUS TUF, Lenovo e Kali, con tre serie storiche per CPU e tre per RAM.
Fermando il solo Prometheus, lo storico è diventato indisponibile e i
campioni live hanno continuato ad aggiornarsi sui tre PC. Una richiesta
diretta all'API locale di Prometheus priva di credenziali ha ricevuto `401`.
Il collector di collaudo è stato riattivato con l'attività Windows.
Un calcolo SHA-256 inviato a Kali via MCP è terminato con codice 0.
Il collector sul Lenovo ha campionato il passaggio da zero a un job in
esecuzione e il successivo incremento del contatore dei job completati.

In un ciclo di raccolta della nuova build dal Lenovo, tutti e tre i PC
hanno fornito il tempo di risposta. Il worker ASUS TUF ha rilevato una GPU
con 6 GiB di VRAM. I worker di Lenovo e Kali non esponevano la misura della
VRAM durante la prova. Il collector pilota è rimasto attivo durante il test.

Su una finestra di 36,64 secondi con il pilota operativo, il collector
ha usato 0,094 secondi di CPU e Prometheus 0,125. I working set alla fine
erano rispettivamente 19,8 MiB e 21,4 MiB. La directory dello storico è
cresciuta di 943 byte e occupava circa 256,4 MiB. La misura riguarda
i due processi principali. I contatori I/O di processo includono
più tipi di I/O e non attribuiscono il traffico SSH ai singoli nodi.

Due raccolte dal Lenovo a 15 secondi di distanza hanno prodotto quattro
richieste remote di risorse. I comandi inviati a Ubuntu e Kali occupavano
360 byte complessivi e le risposte JSON 4.506 byte. La lettura del Lenovo
era locale. Queste cifre misurano il payload applicativo. Il traffico
effettivo include anche l'autenticazione SSH, la cifratura e i pacchetti
di rete, che restano da misurare.

Su Ubuntu la stessa dashboard è stata aperta in WebKitGTK 4.1 con un
collector locale di prova. Il grafico ECharts ha mostrato i dati di
esempio in millisecondi, insieme alla VRAM e ai campi mancanti del nodo
irraggiungibile. La prova verifica la pagina condivisa. L'integrazione
della scheda nella GUI Linux resta da completare.

## Sviluppo dopo il checkpoint

Il piano completo mantiene sette aree per la dashboard:

1. Panoramica infrastruttura.
2. CPU e memoria.
3. GPU e acceleratori.
4. Archiviazione e rete.
5. Calcolo distribuito.
6. Dettaglio nodo.
7. Storico prestazioni.

I prossimi collaudi estendono le metriche in base alle capacità effettive,
misurano l'impatto su CPU, RAM, disco e rete durante lavori distribuiti e
qualificano disconnessione e ritorno di un nodo mentre il collector è
attivo. La dashboard HTML, CSS e JavaScript è riutilizzabile con WebKitGTK
in un'integrazione Linux dedicata. L'accesso da Ubuntu allo storico del
Lenovo richiederà un percorso autenticato prima di abilitare la scheda.
