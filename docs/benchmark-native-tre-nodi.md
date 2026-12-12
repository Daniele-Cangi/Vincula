# Riprodurre il benchmark CPU nativo a tre nodi

## Esecuzione automatica da MCP

`tools/benchmark_mcp.py` usa il profilo `vincula` già configurato. Con
l'interprete Python 3.11 o successivo che contiene l'SDK MCP si può
eseguire il protocollo completo con questo comando.

```sh
python3 tools/benchmark_mcp.py --nodes ubuntu windows kali --report report-cpu.json
```

Il primo nodo è quello del confronto seriale e parallelo locale. Gli
altri due completano la ripartizione. Il programma controlla che i worker
siano disponibili e liberi, prepara gli input in cartelle temporanee,
esegue i tre ordini documentati e verifica hash e conteggi dei primi. I
dati vengono generati sui destinatari prima dei casi misurati. Il report
conserva i job, i tempi osservati dal coordinatore e dai processi e gli
esiti della pulizia. Dopo una campagna riuscita rimuove soltanto le proprie
cartelle. In caso di errore conserva le ricevute raccolte e i dati di prova
per poter verificare l'esito dei job originali. L'opzione `--rounds 1`
esegue un controllo breve della procedura.

Per misurare il costo della copia nello stesso carico, aggiungere
`--copy-roots` con tre voci `ALIAS=PERCORSO_ASSOLUTO` nell'ordine dei
nodi. Ogni voce indica un'autorizzazione file esistente e la relativa
cartella sul nodo. La prova alterna tre casi con input già disponibili e
tre con copia durante il benchmark. Nei casi con copia, il primo nodo
conserva la propria parte e inoltra le altre due ai destinatari, per
512 KiB complessivi. I due trasferimenti possono procedere in parallelo.
Ogni destinatario inizia a calcolare dopo la pubblicazione verificata
della propria parte. Le cartelle di destinazione sono nuove per ogni
caso con copia. Il report distingue le durate delle singole copie e
quella totale vista dal coordinatore.

Su Windows la preparazione consente l'accesso esplicito al SID
dell'account di esecuzione nella sola cartella temporanea del benchmark.
Le copie pubblicate via SSH ereditano l'accesso anche quando il processo
che pubblica usa il token elevato dello stesso account. La cartella
autorizzata e le autorizzazioni degli altri file restano invariate.

Nel primo tentativo del 12 dicembre il Lenovo ha confermato la copia e
il relativo SHA-256, ma il worker ha ricevuto `PermissionError` aprendo
il file. La preparazione della cartella temporanea ha risolto questo
caso di collaudo. La [correzione candidata alla pubblicazione](https://github.com/Daniele-Cangi/Vincula/pull/61)
è stata poi verificata sul Lenovo con un'altra cartella e senza aggiungere
un'autorizzazione al SID nella DACL.
Prima di ciascun caso il runner attende una conferma recente e l'assenza
di lavori sui worker. Esaurita l'attesa, conserva le ricevute e termina.

### Misura sui tre PC dell'11 dicembre

Il profilo MCP `dc123ad` ha completato nove casi, con tutti gli hash e
i conteggi dei primi verificati. L'ammissione è rimasta a un lavoro per
nodo. Il report contiene 21 ricevute, di cui tre per la preparazione,
quindici per i casi misurati e tre per la pulizia.

| Modalità | Durata mediana dal coordinatore |
| --- | ---: |
| Seriale su Ubuntu | 28,63 s |
| Parallelo su Ubuntu | 13,03 s |
| Distribuito su Ubuntu, Lenovo e Kali | 11,41 s |

Con i dati già presenti sui nodi, il distribuito ha ridotto il tempo del
12,43% rispetto al parallelo locale e del 60,14% rispetto al seriale. Kali
ha restituito per ultimo il proprio risultato in tutti e tre i casi
distribuiti. Le durate includono invio e raccolta dei risultati attraverso
MCP e riguardano il carico CPU fisso su questa rete.
[Ricevute e misure dei singoli casi](collaudi/2026-12-11-native-cpu-mcp-benchmark.json).

### Misura con copia del 12 dicembre

| Modalità distribuita | Durata mediana dal coordinatore |
| --- | ---: |
| Input già presenti | 12,46 s |
| Copia di due parti da 256 KiB | 21,74 s |

La copia ha aggiunto 9,29 s tra le due mediane, circa il 75% del tempo
senza copia. I tre invii al Lenovo hanno richiesto 6,77–7,04 s e quelli
a Kali 3,53–4,81 s, dalla richiesta alla pubblicazione. Mentre le copie
procedevano, Ubuntu poteva già calcolare la parte locale. I sei casi,
le sei copie e la pulizia delle tre cartelle sono stati verificati.
Il report conserva anche i due tentativi di qualifica interrotti prima
del completamento. Le mediane usano i sei casi di una sola campagna
completa. La misura riguarda 512 KiB di input logici per caso con copia e
comprende le operazioni MCP e di pubblicazione.
[Ricevute delle prove con copia](collaudi/2026-12-12-native-cpu-mcp-benchmark-copy.json).

### Misura su Ethernet e Wi-Fi del 12 dicembre

ASUS TUF ha coordinato la prova con il Lenovo sulla Ethernet dedicata e
Kali via Wi-Fi. Il runner ha usato un profilo MCP di prova e i worker
esistenti. Gli input erano già locali. Per ripetere la misura con lo stesso
ordine di prove, usare il runner della revisione associata al report senza
`--copy-roots`.

```sh
python3 tools/benchmark_mcp.py --config /percorso/profilo-di-prova.toml \
  --nodes ubuntu windows kali --rounds 3 --report report-cpu-rete-mista.json
```

| Modalità | Durata mediana dal coordinatore |
| --- | ---: |
| Seriale su ASUS TUF | 32,165 s |
| Parallelo su ASUS TUF | 15,177 s |
| Distribuito sui tre PC | 19,523 s |

I nove casi e la pulizia delle tre cartelle sono stati verificati. Kali
ha terminato per ultimo in ogni caso distribuito, con 16,25–23,87 s di
calcolo locale. Queste durate comprendono esecuzione e coordinamento e
non consentono di isolare il costo della rete. Il collaudo con tutti e
tre i PC su Ethernet è ancora da eseguire.

Una prova separata ha diviso lo stesso carico in 30 blocchi, assegnandone
12 ad ASUS TUF, 11 a Lenovo e 7 a Kali. Il piano replicato ha completato
il lavoro verificato in 21,445 s. Calibrazione e anteprima hanno
richiesto rispettivamente 8,059 s e 1,402 s, misurate a parte.

Quattro esecuzioni successive hanno riutilizzato la stessa ripartizione,
gli stessi comandi e gli stessi limiti. La mediana con avvio diretto e
lettura dei job è stata di 12,219 s. Con invio del piano replicato e
lettura dei risultati è stata di 16,944 s. La differenza include
scritture, letture delle repliche e API di attesa diverse. I tempi
escludono anteprima e calibrazione. Tutti i risultati sono stati
verificati.

[Ricevute, tempi dei singoli casi e hash degli input](collaudi/2026-12-12-native-cpu-mixed-network.json).

## Protocollo di riferimento

Il confronto misura la stessa attività in tre modalità: seriale su Ubuntu (S),
parallela sul solo Ubuntu (L), distribuita fra Ubuntu, Windows e Kali (D).
Il riferimento è il [resoconto del collaudo](collaudo-benchmark-nativo.md), con
[risultati strutturati](collaudi/2026-11-29-native-cpu-benchmark.json).
La modalità L è essenziale: un vantaggio rispetto a un solo processo seriale
non dimostra un vantaggio rispetto alle risorse locali usate in parallelo.

`tools/benchmark_parallel.py` estrae il meccanismo del wrapper inline usato nel
collaudo del 29 novembre per facilitarne la riproduzione. L'helper pubblico
è stato aggiunto dopo quella prova. Non include client MCP, credenziali, scoperta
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
