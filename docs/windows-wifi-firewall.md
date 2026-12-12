# Regole Wi-Fi per i nodi associati su Windows

Il comando [refresh-windows-wifi-firewall.ps1](../tools/refresh-windows-wifi-firewall.ps1)
calcola le regole per i computer che l'operatore ha già autorizzato.
Gestisce SSH e le porte TCP della regola Deskflow locale indicata nel
profilo. Ogni regola vincola il programma, l'interfaccia, il profilo,
l'indirizzo locale e il singolo indirizzo del peer.

Il file di configurazione amministrativa contiene l'interfaccia Wi-Fi,
le reti approvate con l'identità MAC del gateway e i peer con i loro
UUID e indirizzi MAC già verificati.

```json
{
  "version": 1,
  "interface": "Wi-Fi",
  "desktop_rule": "Vincula-Desktop-Managed-Example",
  "profiles": [
    {"name": "Rete approvata", "gateways": ["02:00:00:00:00:01"]}
  ],
  "peers": [
    {"id": "197d858e-a127-43b0-941f-39ef4a4935d3", "macs": ["02:00:00:00:00:02"]}
  ]
}
```

Dalla cache dei vicini e tramite ARP sulla rete approvata il comando
ricava gli indirizzi correnti. Un peer ambiguo o assente perde le sue
regole gestite alla successiva applicazione. Un profilo sconosciuto o
un gateway diverso non produce regole. Gli altri gruppi del firewall
restano sotto il controllo dell'operatore.

```powershell
.\tools\refresh-windows-wifi-firewall.ps1 -PolicyPath C:\Percorso\wifi-policy.json
.\tools\refresh-windows-wifi-firewall.ps1 -PolicyPath C:\Percorso\wifi-policy.json -Apply
```

La prima invocazione è in sola lettura. La seconda richiede una console
amministrativa e riconcilia soltanto il gruppo dedicato.

## Avvio automatico

L'[installatore del task](../tools/install-windows-wifi-task.ps1) verifica
gli SHA-256 dello script e della configurazione prima di preparare
l'attività. Senza `-Apply` il motore nativo di Utilità di pianificazione
analizza la definizione e restituisce l'anteprima. Con `-Apply` il comando
richiede l'autorizzazione amministrativa locale, pubblica i file in
`%ProgramData%\Vincula-WiFiPolicy` con ACL per SYSTEM e Administrators
e registra il task. Due istanze non possono operare in parallelo.

L'attività ricalcola le regole all'avvio, agli eventi di connessione
o disconnessione e ogni minuto. Il trigger periodico copre i cambi
d'indirizzo che non producono un evento di rete. La durata di una
singola esecuzione è limitata a un minuto.
[Intervallo di ripetizione di Utilità di pianificazione](https://learn.microsoft.com/en-us/windows/win32/taskschd/taskschedulerschema-interval-repetitiontype-element)

L'installazione richiede `-PolicyPath`, `-PolicySha256` e
`-ScriptSha256` per il comando di riconciliazione. Usare le impronte del
pacchetto e del profilo revisionati prima dell'installazione.

Su un computer con l'attività precedente **Vincula Wi-Fi Firewall**,
aggiungere `-MigrateLegacy` a `-Apply`. La migrazione verifica l'azione
e l'identità di servizio dell'attività precedente. Applica le nuove
regole solo su una rete approvata con tutti i peer configurati
raggiungibili. Dopo la registrazione disabilita e ferma l'attività
precedente, conservandone la definizione. Le regole al di fuori del
gruppo dedicato alla nuova attività rimangono in vigore.
