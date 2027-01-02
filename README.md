# RenkuDrop (`Drop`)

[![CI](https://github.com/ltouati/RenkuDrop/actions/workflows/ci.yml/badge.svg)](https://github.com/ltouati/RenkuDrop/actions/workflows/ci.yml)

Share files, folders, and text over your local network with RenkuOS and LocalSend devices—no accounts or cloud required.

![Drop — Send Tab and Nearby Devices (Light mode, French)](docs/screenshots/drop-send-light-fr.png)

| Receive Settings & Fingerprint — Dark mode | Transfer History — Dark mode (Japanese) |
| :---: | :---: |
| ![Drop Receive Dark](docs/screenshots/drop-receive-dark.png) | ![Drop History Dark Japanese](docs/screenshots/drop-history-dark-ja.png) |

## What it does

- **Works with LocalSend v2:** Discovers nearby devices automatically on your LAN (or connects directly by IP) and exchanges files, folders, and text with LocalSend on macOS, iOS, Android, Linux, Windows, and other RenkuOS machines.
- **Encrypted transfers & PIN protection:** Uses TLS 1.3 with SHA-256 device fingerprints. Incoming transfers ask for confirmation by default (`Ask First`), support an optional Receive PIN, or accept automatically (`Quick Save`) on trusted networks.
- **Files, folders & text snippets:** Queue multiple files or folders—or drop paths on the command line—and send text snippets with full selection, clipboard support, right-click menus, and blinking carets that disarm to 0 Hz when unfocused.
- **Zero-CPU background receiver:** Runs silently in the background (`--background`) using event-driven wakeups and AF_UNIX control sockets (0 Hz idle polling) so incoming files arrive without wasting CPU or battery.
- **Control Center quick toggle:** Includes a RenkuShell Control Center widget to switch receive mode (`Ask First`, `Quick Save`, `Off`) without opening the window.
- **5 languages out of the box:** English, French, German, Spanish, and Japanese catalogs following your Haiku Locale settings in Light or Dark mode.

## Quick Start

Install the package on RenkuOS (`x86_64`):

```sh
pkgman install renku_drop
```

Open **Applications → Drop**, or pass files directly from Terminal:

```sh
renku-drop                     # Open Drop
renku-drop notes.txt photo.png # Open Drop with files queued to send
renku-drop --background        # Run event-driven background receiver
```

## Keyboard Shortcuts

All `Alt+` shortcuts also accept `Ctrl` / `Cmd`.

| Action | Shortcut |
| :--- | :--- |
| Add files / Add folder | `Alt+O` / `Alt+Shift+O` |
| Connect by IP | `Alt+K` |
| Open Downloads folder | `Alt+D` |
| Rescan nearby devices | `Alt+R` |
| Switch to Send / Receive / History tab | `Alt+1` / `Alt+2` / `Alt+3` |
| Cut / Copy / Paste / Select All | `Alt+X` / `Alt+C` / `Alt+V` / `Alt+A` |
| Confirm or decline dialog / Close menu | `Enter` / `Esc` |
| Quit | `Alt+Q` |

<details>
<summary><strong>Command-Line Options</strong></summary>

```sh
renku-drop [options] [FILES...]

# GUI & background options
  --background                      Run event-driven background receiver (0 Hz idle)
  --tab <send|receive|history>      Initial tab
  --dark / --light                  Force Dark or Light theme
  --locale <en|fr|de|es|ja>         Override UI language
  --port <PORT>                     Override TCP port (default: 53317)
  --settings-dir <DIR>              Use an isolated settings directory
  --download-dir <DIR>              Override received files folder
  --plain-http                      Use HTTP instead of HTTPS for CLI probes/sends

# Headless CLI transfers
  --probe <IP[:PORT]>               Query a peer's alias and fingerprint
  --send-file <IP[:PORT]> [--pin <PIN>] <FILES...>
  --send-text <IP[:PORT]> <TEXT> [--pin <PIN>]
  -h, --help                        Show usage
```

</details>

<details>
<summary><strong>Building from Source</strong></summary>

Run host unit tests and lints on Linux:

```sh
cargo test --locked --workspace --target x86_64-unknown-linux-gnu
cargo clippy --locked --workspace --target x86_64-unknown-linux-gnu --all-targets -- -D warnings
```

Cross-compile and build the `.hpkg` archive for RenkuOS (`x86_64`):

```sh
cargo build --locked --workspace -Z build-std=std,panic_unwind --release --target x86_64-unknown-haiku
./scripts/build-hpkg.sh
```

</details>

<details>
<summary><strong>Architecture &amp; Privacy/Security</strong></summary>

- **Safe Rust workspace (`#![forbid(unsafe_code)]`):** `crates/renku-drop-core` implements LocalSend v2 UDP multicast discovery (`224.0.0.167:53317`), pure-Rust TLS 1.3 with ECDSA P-256 self-signed certificates and SHA-256 fingerprints, and protocol handlers; `crates/renku-drop-widget` provides the RenkuShell Control Center plugin.
- **Defensive receive path:** Sanitizes incoming filenames against path traversal, verifies optional PIN challenges (`401`), and writes received files atomically into `~/Downloads`.
- **Event-driven IPC & graceful takeover:** Background and GUI instances coordinate over hardened AF_UNIX datagram wake sockets (with `EINTR` retry and `(dev, ino)`-verified teardown) so idle wakeups stay at 0 Hz.

</details>

## License

MIT — see [LICENSE](LICENSE).
