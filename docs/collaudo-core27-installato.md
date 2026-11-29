# Runtime a 27 helper installato sui tre PC

Il 29 novembre 2026 Ubuntu, Windows e Kali sono stati aggiornati al sorgente
`6badd90694c6820993fe849699fcffa0184f8f15`, albero Git
`308fc10801cd5be359e23ba3e36e2d1078bd7c08`. Questo albero coincide con quello
della fusione della PR #34, `734f376f14962d3696ee258b94869990bc1a2f9d`.
Il pacchetto installato contiene 27 helper; sette hanno mantenuto identità e
protezioni originali. La sorgente completa comprende 269 file Git e il manifest.

## Risultati verificati

| Controllo | Ubuntu | Windows | Kali |
| --- | --- | --- | --- |
| Uscita della procedura di aggiornamento | 0 | 0 | 0 |
| Ammissione dei lavori al termine | aperta | aperta | aperta |
| Helper e metadati del nuovo worker | verificati | verificati | verificati |
| Cronologia, policy, PATH e protezioni | preservati | preservati | preservati |
| Client SDK nuovo, sul server installato | 39 strumenti | 39 strumenti | 39 strumenti |
| Nodi disponibili da ciascun client | tutti e tre | tutti e tre | tutti e tre |
| Esecuzione generale | full, abilitata | full, abilitata | full, abilitata |
| Prova reale via MCP | Python, uscita 17 | PowerShell, uscita 17 | Python, uscita 17 |

Le prove di esecuzione hanno usato argv liberi, senza registrare programmi.
Il codice 17 era richiesto deliberatamente: sono stati verificati il risultato
originale e il messaggio su stdout. Il risultato PowerShell è stato letto dopo
la conclusione del processo, conservando il codice corretto.

La verifica indipendente ha confrontato sorgenti, helper, protezioni e metadati
con le ricevute originali. Ha verificato anche la continuità della cronologia,
le attestazioni fresche del successore e l'assenza del gate di manutenzione.
Le osservazioni successive dei processi sono confronti con le ricevute: non
attribuiscono nuova autorità di arresto a un PID salvato.

I dati pubblicabili e i digest delle ricevute sono in
[core27-installed.json](collaudi/2026-11-29-core27-installed.json).
Backup delle configurazioni, cataloghi locali, capsule amministrative e log
completi restano privati. Non sono stati riavviati sistemi operativi, Codex,
Desktop o i programmi degli altri agenti.

## Avvio e percorsi

Ubuntu conserva la sua unità utente; Windows conserva il task interattivo con
livello Limited. Su Kali il servizio di sistema usa la nuova release e conserva
il precedente drop-in. Windows usa una nuova directory privata delle sorgenti:
le ACL della vecchia directory delle versioni non sono state modificate.

I client MCP devono avviare Python con `-B` seguito da `agent/server.py`.
Anche i comandi di verifica stdio usano `-B`, per mantenere invariata la sorgente
controllata. Le prove con i nuovi client non dimostrano il ricaricamento delle
connessioni Codex già aperte.

## Verifiche ancora distinte

Questa ricevuta riguarda installazione, metadati e primitive di esecuzione.
Le nuove policy file/copia sono rimaste disabilitate e i grant file vuoti durante
il collaudo: prima delle prove dati servono configurazione del proprietario,
grant e profili controller. Concorrenza, trasferimenti grandi e benchmark devono
essere collaudati sul runtime installato con ricevute separate.

Le sessioni `open_shell` conservano comandi di catalogo; `execute_process`
accetta argv liberi e stdin iniziale fino a EOF. Un terminale PTY con input
incrementale resta un incremento separato. Anche la ripresa degli endpoint di
trasferimento è distinta dalla ripresa del controller autonomo dopo Stop.
Windows può essere endpoint e origine del client; l'autorità I/O autonoma
attuale richiede Linux.

Il task Windows rimane interattivo: questo collaudo non prova un servizio Windows
headless. Le precedenti prove di avvio headless, recupero e prestazioni restano
documentate separatamente nelle guide [Core](core-service.md),
[recupero della triade](collaudo-recupero-triade.md) e
[benchmark CPU](benchmark-cpu-tre-nodi.md).
