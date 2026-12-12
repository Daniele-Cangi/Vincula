# Catalogo dei nodi nelle applicazioni

La scheda **Nodi** legge e modifica il registro comune di Vincula. Il salvataggio aggiorna l’identità e il percorso SSH del computer; non collauda la connessione. **Layout desktop e prerequisiti** configura il gruppo e mostra l’anteprima descritta sotto. **Avvia gruppo**, nella scheda Mouse e tastiera, usa i membri del catalogo e i relativi prerequisiti desktop. Stato Windows, trasferimenti e PowerShell conservano il profilo della coppia originale.

Il pannello mostra nome, famiglia, UUID e descrizione del collegamento. **Aggiungi**, **Modifica** e **Rimuovi** usano il CLI JSON `agent/nodes.py`. Il modulo contiene UUID, nome, famiglia, tipo di collegamento, indirizzo, porta, utente, file identità, file known_hosts e rete. Per aggiungere un computer remoto usa il suo UUID Vincula verificato. L’UUID di un nodo già registrato è immutabile. I campi non esposti dal modulo, inclusi gli alias, vengono conservati. Su Linux il modulo espone anche `identity_agent` e indirizzo di bind, conservando la rotta Core quando si modifica nome o indirizzo.

Ogni modifica invia la revisione letta con `expected_revision`. Quando un altro client aggiorna il registro, la GUI segnala il conflitto e propone di aggiornare l’elenco e riaprire il modulo. Il runtime protegge il nodo locale e i riferimenti del layout desktop durante la rimozione.

Le operazioni del catalogo e i moduli di modifica sono asincroni e modeless. Lo stop della condivisione resta accessibile durante un salvataggio o un trasferimento. Alla chiusura dell’app, un salvataggio già avviato completa la sua risposta prima della chiusura della finestra.

## Individuazione del runtime

`VINCULA_RUNTIME` indica la radice di un runtime completo, contenente `agent/nodes.py`, `agent/node_registry.py` e `agent/desktop_layout.py`. Un override esplicito viene verificato e produce un errore chiaro se il runtime manca.

La ricerca automatica usa la cartella dell’app, la radice della checkout ricavata dalla posizione dell’app e il percorso standard della piattaforma.

| Piattaforma | Runtime standard | Interprete predefinito |
| --- | --- | --- |
| Linux | `~/.local/share/vincula/runtime` | Lo stesso Python della GUI |
| Windows | `%LOCALAPPDATA%\Vincula\runtime` | `py -3` |

`VINCULA_PYTHON` può indicare il percorso di un interprete Python dedicato. Le due app chiamano il CLI con `--desktop-catalog`: `VINCULA_NODE_REGISTRY` ha precedenza, poi viene letta la selezione privata `catalog.json` predisposta dal servizio grafico, infine il percorso standard. La selezione è la stessa di «Avvia gruppo», quindi un nodo aggiunto dalla scheda Nodi compare nel catalogo usato dal gruppo. Il CLI senza questo argomento conserva la scelta headless precedente.

La selezione si trova in `~/.local/share/vincula-desktop/catalog.json` su Linux e `%LOCALAPPDATA%\Vincula-Desktop\catalog.json` su Windows. Un file presente ma non valido, non privato, collegato o troppo grande produce un errore: non viene aperto silenziosamente un catalogo alternativo. Stop e stato d'emergenza continuano a ignorare la selezione e il mutex del registro.

Per una distribuzione minima del pannello si possono copiare `nodes.py`, `node_registry.py` e `desktop_layout.py` in una cartella `agent` accanto all’app. Senza una selezione desktop privata il catalogo manuale resta disponibile. Se tale selezione è presente, serve anche `desktop_security.py` per verificarne i permessi; un runtime incompleto richiede l'aggiornamento. Le azioni sugli inviti richiedono anche `node_enrollment.py`. Il runtime completo condiviso con MCP è il percorso di installazione raccomandato per gli incrementi successivi. Le nuove GUI richiedono il CLI aggiornato che riconosce `--desktop-catalog`.

## Distribuzione delle GUI

Su Linux mantieni `node_catalog.py` accanto a `windows-dock.py`, insieme ai moduli già richiesti dall’app. La GUI richiede GTK 3 e Python 3.10 o successivo per il runtime del catalogo. In una checkout la ricerca del runtime trova automaticamente la cartella `agent` della radice.

Su Windows la build WinForms richiede anche `System.Web.Extensions.dll` per la serializzazione JSON. Il comando nella README include il riferimento. Il PC deve avere `py -3` con Python 3.10 o successivo disponibile oppure `VINCULA_PYTHON` configurata. L’app può essere compilata direttamente in `outputs/Linux Dock` per usare la ricerca della checkout, oppure distribuita con il runtime in uno dei percorsi indicati.

La PR #20 aggiunge su main `f304b91` il [bootstrap locale delle credenziali SSH](ssh-credentials-bootstrap.md) per le sessioni utente che lo utilizzano. Il [Core ricevente Linux](core-service.md) viene configurato separatamente per partire senza login grafico o bootstrap dell'agente SSH sul destinatario. La presenza di questi componenti non prova l'avvio delle GUI o il funzionamento del desktop multinodo.

## Compatibilità e passaggi successivi

Quando il registro manca, la scheda mostra il profilo a due PC e offre **Registra questo PC**. Questa operazione crea l’identità locale con un UUID. Se esiste un profilo legacy configurato, il nodo locale conserva il relativo alias storico. Le installazioni nuove iniziano con alias vuoti.

Un profilo SSH legacy di un nodo già registrato rimane selezionabile nel modulo. Per passare a un percorso esplicito si sceglie **SSH esplicito** e si compilano i campi. **Da configurare** rimuove il percorso del nodo dal registro.

Per gli [inviti pubblici](node-enrollment.md), **Esporta invito** conserva l’UUID del computer e la sua chiave host pubblica; **Importa invito** richiede il confronto indipendente dell’impronta e una rotta propria di questa origine. Il modulo manuale resta disponibile. La registrazione non autorizza la chiave dell’origine sul destinatario e non attiva automaticamente worker o desktop.

## Verifica del nodo

**Verifica nodo**, nella scheda Nodi e nel risultato dell’importazione, apre una finestra modeless e interroga il nodo selezionato. La verifica parte solo dopo l’azione esplicita; il costruttore della finestra non apre connessioni. Il risultato è vincolato agli UUID dell’origine e del destinatario e alla revisione richiesta. La finestra mostra l’UUID del nodo, la revisione del catalogo, il digest della rotta e la data dell’osservazione.

| Controllo | Cosa dimostra |
| --- | --- |
| SSH | Autenticazione sulla rotta esplicita con il pin host configurato. Sul nodo locale non è applicabile. |
| Identità | Corrispondenza dell’UUID persistente letto nei cataloghi del destinatario. Cataloghi discordanti o illeggibili restano espliciti. |
| Helper | Compatibilità dei byte di sei file installati con quelli del runtime di verifica. Non certifica il processo worker attivo. |
| Permessi | Policy `ask`/`full` e opt-in all’esecuzione generale osservati in sola lettura, se gli helper sono compatibili. |
| Worker | Rimane **Servizio autonomo non verificato**: serve un collaudo separato. |
| Desktop | Rimane non verificato: include motore, TLS, sessione, consenso, input e appunti. |

La verifica non cambia registro, credenziali o permessi e non avvia lavori sul destinatario. Una modifica concorrente a catalogo, rotta o pin invalida il risultato; aggiorna l’elenco e ripeti il controllo. Il risultato è un’osservazione temporanea della finestra, non uno stato di disponibilità persistente. Le rotte legacy restano utilizzabili dalle funzioni esistenti ma questo nuovo controllo richiede una rotta SSH esplicita.

Lo stop della condivisione resta indipendente dalla verifica e dalle operazioni di trasferimento. Il ponte GUI concede alla nuova azione 75 secondi, mentre le azioni precedenti mantengono 15 secondi; i limiti del trasporto e della raccolta sono descritti nel [contratto di verifica](node-enrollment.md). L’eventuale arresto non confermato del processo di verifica è indicato esplicitamente, senza presentare un esito riuscito.

Serve un runtime completo con `agent/node_probe.py` e le sue dipendenze, oltre a `node_enrollment.py`. Un runtime minimo precedente conserva il catalogo manuale e chiede di aggiornarsi per la nuova azione. La verifica usa lo stesso catalogo dell'app e del gruppo. La selezione desktop può riferirsi al catalogo Core locale; configurare il solo profilo MCP di Codex non crea quella selezione e non migra i dati. Questo incremento non distribuisce le nuove GUI sulle installazioni operative.

## Layout desktop e controlli preliminari

Il modulo modeless permette di scegliere il principale (PC con mouse e tastiera), i membri, gli appunti e le coordinate X/Y di ogni computer. X cresce verso destra, Y verso il basso. Ogni nodo rappresenta il desktop logico di quel PC, anche se contiene più monitor fisici. Il principale deve essere incluso tra i membri.

Le celle devono essere uniche e formare un gruppo connesso tramite lati adiacenti: `(0,0)`, `(1,0)`, `(2,0)` è una fila valida; `(0,0)` e `(2,0)` da sole hanno un vuoto; due celle diagonali non sono collegate. Per questo primo compilatore non esistono schermi con larghezze variabili, collegamenti parziali o salti sopra celle vuote. Un layout non connesso viene rifiutato anche al salvataggio, preservando il file precedente.

**Anteprima** usa l’azione JSON read-only `desktop_preview`, con `desktop` opzionale e `expected_revision`. Restituisce lo snapshot corrente e `desktop_preview` con `layout`, `names`, `links`, opzioni del principale e `preflight`. Non salva file, avvia programmi o apre connessioni. I nomi Deskflow derivano esclusivamente da `vincula-<UUID>`; etichette, alias e sistema operativo non entrano nel testo della configurazione. L’ordine è stabile e tutti i collegamenti sono reciproci.

Le opzioni previste richiedono TLS e verifica delle impronte. Gli appunti producono `server.enableClipboard` e `clipboardSize` nelle impostazioni Deskflow moderne; il testo del layout contiene schermi e collegamenti. I percorsi del certificato e del layout e la lista dei peer fidati verranno completati dal provisioning. Queste opzioni sono un’anteprima strutturata, non un file di avvio pronto. La sintassi segue la documentazione ufficiale [Command Line](https://github.com/deskflow/deskflow/wiki/Command-Line), [Server Text Config](https://github.com/deskflow/deskflow/wiki/Server-Text-Config) e [GUI Settings](https://github.com/deskflow/deskflow/wiki/GUI-Settings); il controllo della versione effettivamente installata resta un prerequisito.

Il preflight inventaria localmente il binario Deskflow e l’esistenza dei file SSH. **Presente** non significa collaudato. Le capacità dei nodi remoti, autenticazione, forwarding, certificati TLS e consenso grafico sono indicati come mancanti o da verificare. Una chiave host SSH verificata non autentica il certificato TLS Deskflow. Su Wayland occorre verificare i portali InputCapture/RemoteDesktop e Clipboard e il relativo consenso locale; su X11 occorre l’accesso alla sessione grafica. Il preflight non richiede né sostituisce quel consenso e non modifica i livelli agente `ask`/`full`.

L’anteprima restituisce sempre `launchable:false`, `preflight.ready:false` e `active:false`: salvare o visualizzare un layout non avvia il desktop. Il percorso separato **Avvia gruppo** integra [supervisore](desktop-supervisor.md), [coordinatore](desktop-coordinator.md), trasporto e motore gestito, con lease, pin e stop circoscritto. Richiede deployment desktop approvato, rete, sessione e consensi verificati; la connessione MCP da sola non basta. La [qualificazione multinodo](desktop-multinode-implementation.md) descrive sorgenti, installazioni e collaudi distinti. Il primo backend supporta Windows principale. Il salvataggio del layout non altera una condivisione legacy già attiva.

L’instradamento delle altre schede verso il nodo selezionato rimane un incremento distinto.

## Percorso SSH alternativo per un nodo già registrato

Nel catalogo locale, una rotta SSH esplicita senza associazione Discovery
può avere un oggetto `ssh.alternate` con `host`, `network`, la porta
`port` se diversa da 22 e l'eventuale `bind_address`. I due percorsi
devono avere etichette di rete diverse e raggiungere lo stesso servizio
SSH con la stessa chiave host già verificata. L'identità client, il pin
e l'eventuale identità dello stato Core sono condivisi.

«Rileva e riconnetti nodi» e «Avvia gruppo» provano prima il percorso
attuale, poi l'alternativo. Dopo una verifica SSH riuscita, il catalogo
promuove il percorso funzionante e conserva l'altro. Se l'indirizzo Wi-Fi
è cambiato, Discovery può fornire candidati per il percorso etichettato
`Wi-Fi` senza un indirizzo sorgente fisso. Un percorso con un vincolo
sull'indirizzo sorgente conserva quel vincolo. In fase di avvio, un client
Deskflow può usare il nuovo indirizzo del computer principale osservato
sulla connessione SSH dopo aver verificato anche su quell'indirizzo
l'identità già registrata. La scelta vale per la sessione desktop.

In questa fase il secondo percorso viene predisposto nel catalogo.
Occorre che i servizi e le regole del nodo destinatario ammettano già
il collegamento su entrambe le reti.
