# Riprodurre il benchmark CPU nativo a tre nodi

Il confronto misura la stessa attività in tre modalità: seriale su Ubuntu (S),
parallela sul solo Ubuntu (L), distribuita fra Ubuntu, Windows e Kali (D).
Il riferimento è il [resoconto del collaudo](collaudo-benchmark-nativo.md), con
[risultati strutturati](collaudi/2026-11-29-native-cpu-benchmark.json).
La modalità L è essenziale: un vantaggio rispetto a un solo processo seriale
non dimostra un vantaggio rispetto alle risorse locali usate in parallelo.

`tools/benchmark_parallel.py` estrae il meccanismo del wrapper inline usato nel
collaudo per facilitarne la riproduzione. **Questo helper pubblico non è stato
usato nel collaudo già concluso.** Non include client MCP, credenziali, scoperta
dei nodi o nuove registrazioni di comandi. I nodi e i percorsi di esecuzione
restano quelli scelti dall'operatore tramite le normali API Vincula.

## Protocollo in otto passi

1. Usare la stessa versione di `tools/benchmark_cpu.py` e lo stesso interprete
   selezionato su ogni nodo. Nel collaudo il sorgente proviene dal commit
   `6badd90694c6820993fe849699fcffa0184f8f15`; SHA-256:
   `014621b47f9d81a936190211fa722b5e38a601cc4a6c3f33c22aaca9c74a0033`.
   Registrare versione Python, piattaforma, risorse e hash degli input.
2. Preparare localmente su ciascun nodo i tre file sotto descritti: 262144 byte
   ciascuno, identici fra nodi per lo stesso indice. Usare tre lavori di setup
   separati, registrandone i tempi. In questo scenario il trasferimento del
   dataset durante le misure è **0 byte e 0 secondi**: i dati sono già locali.
3. Verificare Core disponibile, stato recente, nessun claim precedente del
   collaudo e profilo che autorizzi l'esecuzione. Lasciare `max_jobs=1` invariato.
   Per ogni invocazione creare un nuovo UUID; conservarlo con nodo, argomenti,
   stato iniziale e ricevuta. Non riusare job di tentativi precedenti.
4. Eseguire S come un lavoro Ubuntu con richiesta CPU 1000m e RAM 64 MiB:
   un processo esegue le parti 0, 1 e 2 in sequenza.
5. Eseguire L come un lavoro Ubuntu con CPU 3000m e RAM 192 MiB: il processo
   padre avvia tre figli CLI prima di raccoglierli. È un solo job con tre figli,
   senza aumentare `max_jobs` e senza avviare altri worker.
6. Eseguire D avviando la parte 0 su Ubuntu, 1 su Windows, 2 su Kali, ciascuna
   come lavoro distinto con CPU 1000m e RAM 64 MiB. Attendere tutti i risultati.
7. Ripetere tre volte negli ordini **S–L–D / D–S–L / L–D–S**. Sono nove casi,
   quindici job misurati e tre di setup: **18 UUID univoci**. Non effettuare
   retry automatici o sostituire una misura fallita con una successiva.
8. Verificare codice di uscita 0, input e oracolo in ogni caso; pubblicare tutte
   le righe, mediane S/L/D e rapporti S/L, S/D e soprattutto L/D. Separare setup,
   lettura, calcolo, CPU, durata dei processi e durata vista dal coordinatore.

## Input e comandi

L'attività conta i primi negli intervalli `[2,1000000)`, `[1000000,2000000)` e
`[2000000,3000000)`, ripetendo ogni calcolo due volte. Il risultato per parte è
rispettivamente **78498, 70435 e 67883**, totale **216816**. Le due passate devono
produrre lo stesso risultato; non raddoppiano il totale riportato.

Questo codice Python genera gli input in una cartella nuova. Eseguirlo
localmente su ciascun nodo con lo stesso contenuto; la sintassi heredoc
dell'esempio è per shell Unix, il codice Python è utilizzabile anche su Windows.

```sh
python3 - <<'PY'
import json
from pathlib import Path

folder = Path('cpu-bench-input')
folder.mkdir()
for index, (start, end) in enumerate(((2, 1000000), (1000000, 2000000), (2000000, 3000000))):
    value = dict(index=index, start=start, end=end, passes=2, padding='')
    value['padding'] = 'x' * (262144 - len(json.dumps(value, separators=(',', ':')).encode()))
    raw = json.dumps(value, separators=(',', ':')).encode()
    assert len(raw) == 262144
    with (folder / f'input-{index}.json').open('xb') as output:
        output.write(raw)
PY
```

Da una checkout del sorgente, sostituire `python3` con l'interprete scelto sul
nodo. Nell'uso MCP passare percorsi assoluti e gli argomenti come array a
`execute_process`, insieme al nodo del registro, alla richiesta di risorse e
al controllo dello stato previsto; non passare una stringa shell.

```sh
# S: un solo processo su Ubuntu
python3 -I -B tools/benchmark_cpu.py --data cpu-bench-input --parts 0 1 2

# L: un solo lavoro Ubuntu, tre figli CLI
python3 -I -B tools/benchmark_parallel.py --program tools/benchmark_cpu.py --data cpu-bench-input --expected-sha256 014621b47f9d81a936190211fa722b5e38a601cc4a6c3f33c22aaca9c74a0033 --timeout 120

# D: questi tre processi sui rispettivi nodi, avviati senza attenderne uno alla volta
python3 -I -B tools/benchmark_cpu.py --data cpu-bench-input --parts 0
python3 -I -B tools/benchmark_cpu.py --data cpu-bench-input --parts 1
python3 -I -B tools/benchmark_cpu.py --data cpu-bench-input --parts 2
```

L'helper verifica l'hash del programma prima di lanciare figli. Usa lo stesso
`sys.executable` per tutti, senza shell; il JSON contiene i tre report originali,
`parent_cpu_s`, `parent_envelope_wall_s` e `children_launch_span_s`. Non modifica
l'attività o i suoi risultati. I test usano oggetti `Popen` simulati: non avviano
il calcolo pesante.

## Tempi, arresto e interpretazione

`read_s`, `compute_s`, `cpu_s` e `worker_wall_s` del programma iniziano dentro
`main`: non comprendono l'avvio dell'interprete. Per L, sommare CPU/lettura/calcolo
dei figli serve a descrivere il lavoro; il massimo dei tempi di calcolo dei figli
descrive la parte critica, non la somma. Tenere separata la CPU del padre.
`parent_envelope_wall_s` include avvio, raccolta e parsing dei figli; non comprende
la verifica iniziale dell'hash del sorgente.

La durata totale del coordinatore include invii MCP, osservazione, attese di
polling e raccolta dei risultati. Sottrarre la durata critica dei processi produce
un residuo di coordinamento, **non una misura della sola latenza di rete**.
Un marker di avvio meno `job.created` sullo stesso nodo comprende coda, lancio e
avvio Python: non è la sola coda. Non sottrarre orologi assoluti di nodi diversi.
La lettura locale può usare la cache del sistema; non è una misura di disco freddo.

Il collaudo usa timeout programma 120 s e limite di osservazione 180 s per caso.
Quest'ultimo è un limite del ciclo di osservazione fra RPC, non una garanzia sulla
durata di ogni RPC. L'helper usa un unico termine di 120 s per la raccolta dei tre
figli; in errore tenta terminate e poi kill, raccogliendo gli oggetti `Popen`
originali con due finestre condivise di 2 s. Una raccolta non confermata è un
errore esplicito, con l'errore iniziale conservato. Le chiamate al sistema per
creare processi non hanno un limite rigido controllato da Python.

Quando l'helper è eseguito tramite Core, il timeout NativeJob deve includere il
margine per la sua pulizia oppure può intervenire prima: la cancellazione di
NativeJob contiene l'intero albero. L'esecuzione CLI autonoma gestisce i propri
figli diretti, senza promettere contenimento di discendenti arbitrari. Non
eseguire questo protocollo su nodi impegnati da altri lavori senza concordare le
risorse; non richiede riavvii o modifiche ai servizi.

Questo scenario non misura trasferimenti del dataset, GPU o memoria condivisa e
non dimostra un'accelerazione universale. Il confronto rilevante è la stessa
attività sulle risorse locali in parallelo e sui tre nodi, includendo il costo di
coordinamento nelle condizioni dichiarate.
