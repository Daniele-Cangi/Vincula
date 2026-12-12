# Listener SSH utente su Wi-Fi approvato

`agent/wifi_ssh_listener.py` riconcilia la sola istanza OpenSSH utente che
accetta Kali. Usa i profili NetworkManager già approvati e le interfacce
note del peer. Verifica prima un vicino o un indirizzo già noto con ARP
mirato e usa la ricerca ARP di Discovery sul profilo approvato quando
serve. Conserva le chiavi ed25519 autorizzate e sostituisce il solo
indirizzo sorgente. In assenza di un peer verificato o di un profilo
univoco, prepara un listener di loopback con il file delle chiavi vuoto.

Usare l'interprete dell'installazione di Discovery, con accesso ad ARP
tramite l'`arping` di iputils già installato. Il criterio JSON privato
contiene `profiles` e `peer_macs` come elenchi, `service` come nome
dell'unità utente e `sshd`, `config` e `keys` come percorsi assoluti. Il
file `keys` è la copia dedicata delle chiavi di Kali, con le restrizioni
`from=` già presenti. Va conservato insieme alla configurazione SSH e al
criterio in una directory privata dell'account. Il listener Ethernet
mantiene la propria unità e i propri file.

Eseguire `wifi_ssh_listener.py --policy PERCORSO_ASSOLUTO` per verificare
la configurazione effettiva. Per attivare l'aggiornamento periodico, usare
un'unità utente `Type=oneshot` che esegue lo stesso comando con `--apply`,
con `TimeoutStartSec=55`. Il timer di collaudo usa `OnStartupSec=10s`,
`OnUnitInactiveSec=25s` e `AccuracySec=3s`. Avviare il timer con
`systemctl --user enable --now NOME.timer` sotto lo stesso account del
listener. Il programma valida l'istanza OpenSSH prima di pubblicare le
impostazioni e invia `SIGHUP` solo al processo principale se serve un
aggiornamento. [Manuale di sshd](https://man.openbsd.org/sshd) ·
[Manuale di systemctl](https://www.freedesktop.org/software/systemd/man/latest/systemctl.html).

Sul TP-Link il timer ha confermato il listener Wi-Fi e il peer Kali su più
cicli. Una sessione SSH aperta da Kali ha completato la prova anche durante
il rinnovo del listener. Il socket Ethernet, il worker Core e le chiavi
originali sono rimasti intatti. Una simulazione in anteprima con profilo
non approvato ha prodotto il solo loopback. La scansione ARP a freddo ha
rilevato Kali alla ripetizione dopo un primo tentativo senza risposta. Il
passaggio reale a WebCube e il recupero del catalogo MCP di Kali dopo il
cambio di indirizzo restano da verificare.

Il validatore confronta i nomi delle direttive senza distinzione fra
maiuscole e minuscole. Conserva esattamente i valori, compresi i
percorsi dei file. Il candidato ha validato configurazioni temporanee
con OpenSSH 9.6p1 su Ubuntu e 10.6p2 su Kali, usando `sshd -T` e
`sshd -t`. Il collaudo non ha avviato un altro listener né ricaricato
quello in uso.
