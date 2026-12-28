# RenkuDrop (`Drop`)

Zero-config LAN file, folder, and text sharing for **RenkuOS** built on **GPUI** (`renku-gpui`) using the open **LocalSend v2** protocol over UDP multicast discovery (`224.0.0.167:53317`) and pure-Rust **TLS 1.3** with SHA-256 device fingerprints.

Works out of the box with **LocalSend** on macOS, iOS, Android, Linux, Windows, and other RenkuOS machines.

## Features

- **Full LocalSend v2 Interoperability:** UDP multicast discovery + manual `Connect by IP…` fallback, HTTPS TLS 1.3 with pure-Rust ECDSA P-256 self-signed certificates and SHA-256 fingerprint verification.
- **Files, Folders & Text Snippets:** Queue multiple files/folders or compose text snippets in a zero-reflow GPUI editor with full selection, clipboard support, and right-click contextual menus.
- **Secure by Default:** `Ask First` confirmation dialog showing sender alias, IP, short SHA-256 fingerprint, and file list; optional Receive PIN protection (`401` challenge + native PIN modal) and `Quick Save` mode for trusted LANs; strict filename traversal sanitization and atomic file writes into `~/Downloads`.
- **RenkuShell Control Center Plugin:** Ships `/boot/system/add-ons/RenkuShell/ControlCenter/renku-drop-widget` so you can toggle Drop (`Ask First` / `Quick Save` / `Off`) right from Control Center.
- **5-Locale Localization:** Native Haiku `.catkeys` catalogs for English, French, German, Spanish, and Japanese.

## License

MIT — see [LICENSE](LICENSE).
