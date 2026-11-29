# Collaudo file del Core installato nelle sei direzioni

Esito: **6/6 trasferimenti completati** fra Ubuntu, Windows e Kali sul runtime installato `6badd90694c6820993fe849699fcffa0184f8f15` (27 helper, nuovi client MCP da 39 strumenti). Ogni file sintetico misura 67.109.121 byte, cioè 64 MiB + 257 byte, suddivisi in 17 blocchi da massimo 4 MiB. Il payload logico aggregato è 402.654.726 byte; non è una misura del traffico di rete.

| Sorgente | Destinazione | Byte | SHA-256 finale |
|---|---|---:|---|
| ubuntu | windows | 67,109,121 | `cdf3e11c488bce85b499994064a1e16cc97216aff2f4e88f2e577385122d7910` |
| windows | ubuntu | 67,109,121 | `04cc9688c697de6e086b7f6cd2352dc948cfa029a93f506ee9bc5195f6e95451` |
| ubuntu | kali | 67,109,121 | `cdf3e11c488bce85b499994064a1e16cc97216aff2f4e88f2e577385122d7910` |
| kali | ubuntu | 67,109,121 | `dd54f449e81b9736c56d408495cbde18e8b1ab89a0539126622c5a0b7f042472` |
| windows | kali | 67,109,121 | `04cc9688c697de6e086b7f6cd2352dc948cfa029a93f506ee9bc5195f6e95451` |
| kali | windows | 67,109,121 | `dd54f449e81b9736c56d408495cbde18e8b1ab89a0539126622c5a0b7f042472` |

Ogni direzione conserva una ricevuta di pubblicazione e un calcolo SHA-256 indipendente eseguito sul filesystem del destinatario. Dopo la verifica, entrambi gli endpoint risultano `cleaned` con prenotazione zero. I file finali restano nelle sole cartelle QA autorizzate.

## Ripresa del trasferimento originale

La prima pubblicazione Ubuntu→Windows era terminata con codice 1 prima di acquisire il lock. Un recupero owner-local esplicito ha modificato soltanto le DACL della directory e del file di lock Windows, mantenendo inode, contenuto, owner e gruppo. Non ha installato nuovi helper o riavviato il worker.

Un nuovo client ha ripreso **lo stesso UUID**, con una sola chiamata di resume e nessuna nuova Start: ha verificato i 17 blocchi già persistiti e ha riportato **zero byte ricopiati**. Un nuovo job di commit previsto dal protocollo è terminato 0, producendo la ricevuta e il file finale corretto. Il job originale uscito 1 e la sua cronologia sono conservati immutati.

Il riepilogo dei job file contiene 12 esiti riusciti con codice 0 e il precedente commit fallito con codice 1; tutti i 13 job hanno cleanup confermato. Non si tratta di 13 trasferimenti.

## Confini della prova

I tre audit finali confermano generazioni Core, sorgente completa da 270 file senza cache, profili MCP salvati, accesso full, esecuzione generale e max_jobs=1 invariati. Sono rimasti soltanto i grant QA e la policy endpoint file autorizzati per questa campagna; metadati copia, binding e runtime I/O autonomo sono ancora disabilitati. Nessuna GUI, Deskflow, sessione di altri agenti o sistema operativo è stato riavviato.

Questa prova verifica avanzamento sincrono limitato, pubblicazione, cleanup e ripresa esplicita fra due sessioni. Non dimostra ancora Stop da Windows durante una copia attiva, ripresa conseguente da Kali, throughput, perdita di rete, hard cap OS delle risorse o controller I/O autonomo. Questi restano collaudi separati.

Il JSON associato contiene UUID originali, hash dei manifest e digest delle prove private. Percorsi privati, SID, configurazioni, credenziali e ACL complete non fanno parte del resoconto pubblicabile.

Prove successive: [Stop da Windows e ripresa da Kali](collaudo-stop-windows-ripresa-kali.md). [Ricevuta JSON delle sei direzioni](collaudi/2026-11-29-installed-file-directions.json).
