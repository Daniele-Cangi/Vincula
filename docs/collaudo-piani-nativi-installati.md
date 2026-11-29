# Collaudo di due piani nativi sui tre PC

Esito: entrambi i piani completati sui worker Core27 installati di Ubuntu, Windows e Kali, senza registrare nuovi programmi. Ogni attività ha ricevuto due candidati compatibili; il piano ha selezionato tre destinazioni fisiche diverse.

| Piano | Input | Ripartizione scelta | Risultato e oracle seriale |
|---|---|---|---|
| A | `a.json` | Ubuntu 0–100; Windows 100–200; Kali 200–300 | 9.094.700 |
| B | `b.json` | Kali 0–40; Ubuntu 40–180; Windows 180–300 | 2.011.442.100 |

Ogni nodo ha ricevuto due input JSON locali distinti, `a.json` e `b.json`: i file contengono il nome del nodo nei metadati e perciò hanno hash diversi fra i PC. I valori numerici seguono le stesse formule sui tre nodi. L’oracolo somma ciascun intervallo dell’input locale del nodo assegnato: non assume un unico file replicato con byte identici.

Sono state usate righe di comando Python native, file e intervalli variabili. Non sono state aggiunte registrazioni software. Le risorse richieste erano una CPU logica e 64 MiB per attività, senza GPU; il limite configurato di un job per nodo è rimasto invariato.

Per entrambi i piani il client Ubuntu originale è stato chiuso dopo l'accodamento e prima della fine della parte Ubuntu, confrontando timestamp dello stesso computer. Nuovi client MCP con i profili salvati hanno ritrovato da Kali e dal vero worker Windows gli stessi manifest, UUID, timestamp di creazione e risultati. Ogni client ha rilevato 39 strumenti. Il secondo client SDK Windows è stato misurato nel contesto Medium (RID 8192).

I sei job dei piani, i tre job di preparazione e i due controller Windows in sola lettura costituiscono 11 job nativi distinti. Tutti sono terminati con codice 0. L'audit SQL in sola lettura ha verificato una sola registrazione di lancio e claim per UUID, rilascio di tutti i claim, assenza di job aggiuntivi con il tag della campagna e cataloghi dei programmi invariati. Nessuna modifica a policy, configurazioni, task o servizi; nessun riavvio o scollegamento di rete.

Il primo osservatore SDK Windows avviato tramite SSH ha rilevato il piano e letto la parte Windows, ma i suoi RPC stdin verso Ubuntu e Kali sono scaduti. L'errore e le diagnostiche restano conservati. I successivi controller SDK nel vero worker Windows hanno recuperato entrambi i piani con lo stesso profilo e codice installato. Il confronto High/Medium descrive contesti diversi e non dimostra da solo la causa dell'errore SSH; il trasporto del collaudo SSH non è stato dichiarato riparato.

Questa prova riguarda correttezza ed esecuzione dopo chiusura del client, non accelerazione computazionale. Non qualifica aggiunta di un nodo, PTY, desktop headless, ripresa IO autonoma, riavvio del sistema o perdita di rete. Identificativi originali, hash dei manifest, hash degli input e delle prove sono nel [JSON del collaudo](collaudi/2026-11-29-native-plans-installed.json). Gli input sono riportati solo per basename; percorsi privati e credenziali non fanno parte del resoconto pubblicabile.

La proprietà pubblicata `output_marker` è il campo originale `token` rinominato per chiarezza: è un marcatore sintetico di correlazione piano/parte, non una credenziale. I risultati originali e gli hash di manifest e prove non sono riscritti.

Oracolo riproducibile in otto righe Python, con interi a precisione arbitraria anche oltre 2^53 (l’output riporta piano, somma e somma dei quadrati):

```python
a = [i*i + 3*i + 17 for i in range(300)]
b = [i*i*i - 2*i + 31 for i in range(300)]
ranges = {"A": [("ubuntu", 0, 100), ("windows", 100, 200), ("kali", 200, 300)], "B": [("kali", 0, 40), ("ubuntu", 40, 180), ("windows", 180, 300)]}
inputs = {plan: {node: list(values) for node, _, _ in ranges[plan]} for plan, values in [("A", a), ("B", b)]}
for plan in ("A", "B"):
    totals = [sum(inputs[plan][node][start:end]) for node, start, end in ranges[plan]]
    squares = [sum(v*v for v in inputs[plan][node][start:end]) for node, start, end in ranges[plan]]
    print(plan, sum(totals), sum(squares))
```
