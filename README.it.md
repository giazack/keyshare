# KeyShare

[English](README.md)

Condividi la tastiera fisica collegata a un PC con gli altri PC della stessa rete locale.
Un piccolo quadratino sempre in primo piano serve a scegliere dove deve scrivere la tastiera:
clicchi sul quadratino del PC ricevitore e da quel momento i tasti digitati sull'host
appaiono su quel PC; clicchi di nuovo sull'host per tornare a scrivere in locale.

> Attualmente supportato: **Linux** (desktop X11 o Wayland).

## Come funziona

- **Host** = il PC con la tastiera fisica (Bluetooth o USB). Legge gli eventi
  con `evdev` e li invia in TLS 1.3 al client attivo.
- **Client** = un PC ricevitore. Ricrea i tasti con un dispositivo virtuale `uinput`,
  usando il proprio layout di tastiera locale: ogni client mantiene la sua disposizione.
- I PC si **trovano da soli in rete** tramite discovery UDP. Sull'host generi un
  **codice monouso di 6 cifre**, lo dici a chi vuoi collegare e lui lo inserisce nel proprio
  client. Il codice scade dopo 120 secondi e vale per un solo PC.
- Dopo l'accoppiamento i PC si riconnettono automaticamente senza inserire di nuovo il codice.
  Se l'indirizzo IP dell'host cambia (DHCP), il client ricade sul discovery.
- Solo un client alla volta può avere il focus della tastiera. Cambiando client, o
  perdendo la connessione, i tasti premuti vengono rilasciati: non restano tasti "appesi".

Il quadratino ha un menu con tasto destro: **Accoppia nuovo PC**, **PC accoppiati**,
**Cambia tastiera**, **Esci**. È trascinabile e ricorda la posizione in cui lo lasci: al
riavvio torna lì (`~/.config/tastiera-wireless/widget-position.json`). Se la posizione
salvata non è più visibile, ricade in alto a destra. Su Wayland l'app usa XWayland quando
disponibile, così "sempre in primo piano" e il ripristino della posizione funzionano; senza
XWayland il compositor può ignorarli e il quadratino si sposta con il mouse.

L'interfaccia è disponibile in **inglese** e **italiano**. L'inglese è la lingua predefinita:
apri il menu tasto destro del quadratino, poi **Impostazioni**, per scegliere la lingua.
La scelta viene salvata in `~/.config/tastiera-wireless/language.json` e mantenuta dopo
il riavvio.

## Installazione

```bash
curl -fsSL https://raw.githubusercontent.com/giazack/keyshare/main/install.sh | bash
```

Lo script installa il binario in `~/.local/bin`, la regola udev per l'accesso a
`/dev/input` e `/dev/uinput`, e un **servizio systemd utente** (`keyshare.service`)
abilitato su `graphical-session.target`: l'app parte da sola all'avvio della sessione
grafica. La regola `TAG+="uaccess"` dà accesso solo agli utenti con una sessione locale
attiva (comportamento standard delle distro; basta rimuovere la regola per revocarlo).

L'accoppiamento è salvato in `~/.config/tastiera-wireless`: dopo un riavvio i PC
accoppiati si ritrovano e si riconnettono da soli. La cartella mantiene il vecchio nome
per compatibilità con le installazioni esistenti.

Opzioni: `./install.sh --dry-run` mostra le azioni senza eseguirle;
`./install.sh --uninstall` rimuove binario, regola e servizio;
`--uninstall --purge` rimuove anche `~/.config/tastiera-wireless`.

Su Debian/Ubuntu puoi anche installare il `.deb` pubblicato con una release:

```bash
sudo apt install ./keyshare_0.1.1_amd64.deb
systemctl --user daemon-reload
systemctl --user enable --now keyshare.service
```

Il `.deb` installa il binario in `/usr/bin`, la regola udev in `/usr/lib/udev/rules.d` e
l'unit utente in `/usr/lib/systemd/user`. Non abilita il servizio per ogni utente: esegui
una volta i comandi `systemctl --user` qui sopra. Rilogga per far valere la regola udev.

Puoi usare `TW_REPO=owner/repo` per installare da un fork: la fiducia è di chi ospita lo
script.

## Primo avvio

**Sull'host:** apri l'app → "Questo PC ha la tastiera" → scegli la tastiera dall'elenco →
"Continua". Compare il codice a 6 cifre con il conto alla rovescia. Chiudi la finestra:
resta il quadratino, di colore blu (tastiera locale).

**Su ogni client:** apri l'app → "Questo PC la riceve" → inserisci il codice ricevuto →
"Accoppia". Il quadratino compare grigio (in attesa). Cliccandolo diventa verde e la
tastiera dell'host inizia a scrivere qui. Sul quadratino dell'host puoi vedere lo stato
"Attiva su: <PC>".

Se in rete ci sono più host in attesa con lo stesso codice, l'app li elenca e puoi scegliere
quale collegare. In caso di broadcast bloccato, usa "Opzioni avanzate" e inserisci
l'indirizzo IP dell'host.

## Sicurezza

- Accoppiamento con **SPAKE2** sul codice monouso: il codice non viaggia mai in chiaro.
- Dopo il pairing, sessione in **TLS 1.3 mutuo** con certificati self-signed confrontati
  per fingerprint SHA-256 completo (**pinning**, nessun fallback).
- Il codice di pairing non viene mai scritto nei log; cartella di configurazione `0700`,
  file delle chiavi `0600`.
- Il discovery è solo un suggerimento: non autentica e non trasporta tasti. Un annuncio
  falsificato non provoca connessioni né accoppiamenti.

## Build da sorgente

```bash
cargo build --release
cargo test
```

Servono Rust edition 2024 e le librerie grafiche di sistema (`libGL`, `libEGL`,
`libxkbcommon`). Per usare la tastiera serve l'accesso a `/dev/input/event*` e
`/dev/uinput` (regola udev inclusa in `packaging/`).

## Risoluzione problemi

- **La tastiera non compare nell'elenco:** controlla `ls /dev/input/by-id` e i permessi;
  dopo aver installato la regola udev, rilogga o esegui `udevadm trigger`.
- **Il client non trova l'host:** verifica che siano nella stessa rete e che il broadcast
  UDP non sia bloccato; in alternativa usa "Opzioni avanzate" con l'IP dell'host.
- **Il quadratino dice che scrive ma sul client non appare nulla:** `/dev/uinput` non è
  accessibile all'utente. L'app resta in vita ma non inietta tasti (fallback `NullSink`):
  installa la regola udev in `packaging/`, poi rilogga. Controlla con
  `cargo test -- --ignored uinput_device_created`.
- **Il codice non funziona:** è monouso e scade dopo 120 secondi; generane uno nuovo.

## Disinstallazione

```bash
curl -fsSL https://raw.githubusercontent.com/giazack/keyshare/main/install.sh | bash -s -- --uninstall --purge
```

## Licenza

Apache License 2.0 — vedi `LICENSE`.
