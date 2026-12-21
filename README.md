# KeyShare

[Italiano](README.it.md)

Share the physical keyboard connected to one PC with other PCs on the same local network.
A small always-on-top square lets you choose where the keyboard writes: click the square on
the receiving PC and from that moment the keys typed on the host appear there; click the
square on the host to type locally again.

> Currently supported: **Linux** (X11 or Wayland desktop).

## How it works

- **Host** = the PC with the physical keyboard (Bluetooth or USB). It reads events with
  `evdev` and sends them over TLS 1.3 to the active client.
- **Client** = a receiving PC. It recreates the keys with a virtual `uinput` device, using
  its own local keyboard layout, so every client keeps its own layout.
- PCs **find each other automatically** on the LAN via UDP discovery. On the host you
  generate a **one-time 6-digit code**, tell it to the person pairing, and they enter it
  in their client. The code expires after 120 seconds and works once.
- After pairing, PCs reconnect automatically without entering the code again. If the
  host's IP changes (DHCP), the client falls back to discovery.
- Only one client at a time can have keyboard focus. When switching client or losing
  the connection, pressed keys are released: no keys are left "stuck".

The square has a right-click menu: **Pair new PC**, **Paired PCs**, **Change keyboard**,
**Exit**. It is draggable and remembers where you left it: on restart it returns to the
same position (`~/.config/tastiera-wireless/widget-position.json`). If that position is
no longer visible it falls back to the top-right corner. On Wayland the app uses XWayland
when available, so "always on top" and the restored position work; without XWayland the
compositor may ignore them and you can move the square with the mouse.

The interface is available in **English** and **Italian**. English is the default; open
the square's right-click menu, then **Settings**, to choose the language. The choice is
saved in `~/.config/tastiera-wireless/language.json` and survives a restart.

## Installation

```bash
curl -fsSL https://raw.githubusercontent.com/giazack/keyshare/main/install.sh | bash
```

The script installs the binary in `~/.local/bin`, the udev rule for `/dev/input` and
`/dev/uinput`, and a **user systemd service** (`keyshare.service`) enabled on
`graphical-session.target`: the app starts automatically with the graphical session.
The rule uses `TAG+="uaccess"`, so access is granted only to users with an active local
session (standard distro behaviour; removing the rule revokes it).

The pairing data lives in `~/.config/tastiera-wireless`: after a reboot paired PCs are
found and reconnected automatically, without entering the code again. The folder keeps
the old name for compatibility with existing installations.

Options: `./install.sh --dry-run` prints the actions without performing them;
`./install.sh --uninstall` removes binary, rule and service; `--uninstall --purge` also
removes `~/.config/tastiera-wireless`.

On Debian/Ubuntu you can also install the `.deb` published with a release:

```bash
sudo apt install ./keyshare_0.1.2_amd64.deb
systemctl --user daemon-reload
systemctl --user enable --now keyshare.service
```

A `.deb` installs the binary in `/usr/bin`, the udev rule in `/usr/lib/udev/rules.d` and
the user unit in `/usr/lib/systemd/user`. It does not enable the service for each user:
run the `systemctl --user` commands above once. Log out and back in for the udev rule to
take effect.

Use `TW_REPO=owner/repo` to install from a fork: trust the repository that hosts the
script.

## First run

**On the host:** open the app → "This PC has the keyboard" → pick the keyboard from the
list → "Continue". The 6-digit code with its countdown appears. Close the window: the
square stays, coloured blue (local keyboard).

**On each client:** open the app → "This PC receives the keyboard" → enter the code →
"Pair". The square appears grey (waiting). Clicking it turns it green and the host's
keyboard starts typing there. The host's square shows "Active on: <PC>".

If several hosts are waiting with the same code, the app lists them and you can choose
which one to connect to. If broadcast is blocked, use "Advanced options" and enter the
host's IP address.

## Security

- Pairing uses **SPAKE2** over the one-time code: the code never travels in cleartext.
- After pairing, the session uses **mutual TLS 1.3** with self-signed certificates
  compared by full SHA-256 fingerprint (**pinning**, no fallback).
- The pairing code is never written to logs; config directory is `0700`, key files `0600`.
- Discovery is only a hint: it does not authenticate or carry keystrokes. A forged
  announcement cannot trigger a connection or a pairing.

## Build from source

```bash
cargo build --release
cargo test
```

Requires Rust edition 2024 and system graphics libraries (`libGL`, `libEGL`,
`libxkbcommon`). Using the keyboard requires access to `/dev/input/event*` and
`/dev/uinput` (udev rule included in `packaging/`).

## Troubleshooting

- **The keyboard does not appear in the list:** check `ls /dev/input/by-id` and
  permissions; after installing the udev rule, log out/in or run `udevadm trigger`.
- **The client cannot find the host:** make sure both are on the same network and UDP
  broadcast is not blocked; otherwise use "Advanced options" with the host's IP.
- **The square says it is typing but nothing appears on the client:** `/dev/uinput` is
  not accessible to the user. The app stays alive but does not inject keys (`NullSink`
  fallback): install the udev rule in `packaging/`, then log out/in. Check with
  `cargo test -- --ignored uinput_device_created`.
- **The code does not work:** it is one-time and expires after 120 seconds; generate a
  new one.

## Uninstall

```bash
curl -fsSL https://raw.githubusercontent.com/giazack/keyshare/main/install.sh | bash -s -- --uninstall --purge
```

## License

Apache License 2.0 — see `LICENSE`.
