# Listener SSH per un nodo intermedio

L'intermediario usa un listener OpenSSH Linux dedicato a una sola
origine e un solo endpoint SSH di destinazione. Il client verifica i
pin host del listener e del destinatario. Il destinatario continua a
verificare la chiave dell'origine secondo la sua configurazione Core.

Preparare il listener sotto l'account Linux senza privilegi che lo
eseguirà. La directory di destinazione deve essere nuova e trovarsi
dentro una directory privata di quell'account.

```bash
python3 -IB agent/ssh_relay_listener.py \
  --directory "$HOME/.local/share/vincula/relay/lenovo" \
  --sshd /usr/sbin/sshd \
  --public-key "$HOME/.local/share/vincula/relay/controller-identity.pub" \
  --bind 192.0.2.20 --port 2223 --source 192.0.2.10 \
  --target 198.51.100.30 --target-port 22
```

Il risultato include il percorso della configurazione e la chiave host
pubblica da verificare e associare all'UUID dell'intermediario. Il
preparatore genera una chiave host dedicata e verifica l'istanza con
`sshd -t` e `sshd -T`. L'attivazione del listener è un passo
operativo distinto. Il firewall deve consentire al controller approvato
di raggiungere la porta del listener. L'endpoint di destinazione deve
autorizzare la chiave del controller anche per l'indirizzo di origine
usato dall'intermediario.

Il collaudo usa due listener isolati. Copre l'accesso diretto e tramite
intermediario, il ritorno alla rotta diretta, entrambi i pin host, il
rifiuto di una shell, di un'altra porta e di un'altra origine.

```bash
python3 -IB tools/check_single_hop_ssh.py --sshd /usr/sbin/sshd
```
