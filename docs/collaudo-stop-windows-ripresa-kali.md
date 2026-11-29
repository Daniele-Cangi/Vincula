# Stop da Windows durante una copia e ripresa da Kali

Esito: **PASS** sul Core27 installato, senza registrare programmi o cambiare helper, policy, grant, task, servizi, GUI o rete. La copia riguarda un file QA Ubuntu→Kali da 67.109.121 byte (17 blocchi), con autorità Ubuntu.

Dopo due blocchi, il vero worker Windows ha eseguito un unico controller SDK con il profilo MCP salvato: 39 strumenti e integrità Medium (RID8192) misurata nel processo. Il controller ha controllato manifest e trasferimento incompleto, poi ha richiesto Stop una sola volta. Sono rimasti tre blocchi verificati, 12.582.912 byte; entrambi gli epoch sono aumentati, l'header è rimasto identico e non esistevano permit o ricevuta di pubblicazione.

Il client Ubuntu aveva una richiesta advance da un blocco outstanding quando osservava il marker Stop Windows. Quattro resoconti originali mostrano il controller in esecuzione con marker BEGIN e senza END. La richiesta vecchia ha ricevuto precisamente `Stale endpoint epoch`. Questo prova il fencing applicativo; **non certifica che ogni byte TCP o operazione di rete fosse già cessata**.

Il client Ubuntu è terminato; una nuova SDK salvata di Kali ha ritrovato lo stesso UUID e manifest, eseguito una sola resume esplicita e verificato tutti i 17 blocchi. Il prefisso già verificato ha richiesto **zero byte ricopiati**; i soli dati mancanti riportati dall'API ammontano a 54.526.209 byte. La prepare originale è rimasta la stessa e il commit finale è terminato0. Ricevuta e SHA-256 letto direttamente dal filesystem Kali coincidono: `cdf3e11c488bce85b499994064a1e16cc97216aff2f4e88f2e577385122d7910`.

I due endpoint sono poi stati puliti con prenotazioni zero. I tre nuovi job supervisionati (prepare Ubuntu, controller Windows, commit Kali) risultano ciascuno avviato una sola volta, terminato0 e con claim rilasciato. Gli audit indipendenti sui tre nodi confermano sorgenti270/helper27, profili salvati, policy e soli grant QA invariati; resta immutata anche la precedente cronologia del commit Windows fallito.

La prima preflight aveva rifiutato, prima di qualsiasi Start, la nuova generazione Ubuntu perché confrontava il precedente lifecycle. Il collettore in sola lettura è stato corretto, con approvazione del parent, per vincolare due osservazioni fresche della generazione attuale; state_id e sorgenti non sono cambiati. Non è stato riavviato alcun sistema o servizio da questa prova.

Il risultato non qualifica un controller I/O autonomo, ripresa automatica dopo crash, throughput, hard cap OS o perdita di rete. I file QA e gli opt-in già autorizzati restano disponibili per gli altri collaudi. Il JSON associato contiene UUID, hash dei manifest e digest delle prove private, senza percorsi privati, SID o credenziali.

[Ricevuta JSON Stop/ripresa](collaudi/2026-11-29-windows-stop-kali-resume.json). [Campagna delle sei direzioni](collaudo-file-sei-direzioni.md).
