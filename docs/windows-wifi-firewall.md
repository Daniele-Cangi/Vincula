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
amministrativa e riconcilia soltanto il gruppo dedicato. Per seguire
automaticamente i cambi di rete serve collegare la riconciliazione
a un servizio o task amministrativo con script e configurazione
protetti. I primi collaudi usano l'anteprima sul Lenovo e conservano
le regole in produzione.
