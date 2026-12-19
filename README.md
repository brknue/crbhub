# CrbHub

A plain, monochrome, Opera GX-style privacy + security hub for Windows. Every tool opens in its own tab. Press **◉ My data** (top right, or Ctrl+Shift+I) in any tool to see everything publicly visible about you. Press **⏻ Panic** to instantly wipe browsing data, lock every vault and drop all VPN/proxy/Tor connections.

**Installed at:** `%LOCALAPPDATA%\Programs\CrbHub`, with Desktop and Start-menu shortcuts.
**Rebuild:** `npm run package`, then copy `dist/CrbHub-win32-x64` over the installed folder.

## Privacy tools
| Tool | What it does |
|---|---|
| Private Browser | Tracker + fingerprint blocking, HTTPS-only, third-party cookie stripping, cookie pop-ups hidden, encrypted DNS (Quad9), WebRTC leak guard, 5 private search engines, find/zoom. Nothing saved to disk. |
| VPN & Proxy | Free VPN Gate servers + import your own `.ovpn`; a proxy finder that tests public proxies for country and speed; Tor mode; auto location rotation; kill switch; auto-failover. |
| Password Vault | AES-256-GCM + scrypt, generator, strength/breach checks, health report, auto-lock. |
| Secure Notes | Encrypted notes with autosave and their own master password. |
| File Shredder | Multi-pass overwrite + name scramble + delete; system folders refused. |
| Speed Test | Ping, jitter, download, upload through the current route. |

## Report card, tray and Crimson
- **Weekly privacy report card**: the Security Audit keeps a small history (`audit-history.json`: check names and ok/warn only) and shows a grade, what changed since the last check and the score over time. When the last check is a week old, CrbHub re-runs it by itself (read-only) and shows a notification. Turn it off in Settings.
- **Tray**: CrbHub has a tray icon with Open CrbHub, **Open Crimson** (the installed app, or its web version), Settings, Panic and Quit. *Keep running in the tray* (Settings) makes closing the window hide CrbHub instead of quitting.
- **Settings** tool: every CrbHub switch on one page, plus the Crimson section.

## Cyber Toolkit (self-built, Kali-style)
| Tool | Equivalent |
|---|---|
| Port Scanner | `nmap -sT` — open TCP ports, service names, banners |
| Ping | `ping` — alive, RTT, packet loss |
| Traceroute | `tracert` — hop-by-hop path with latency |
| DNS Lookup | `dig` — A/AAAA/MX/TXT/NS/CNAME/SOA/SRV/CAA + reverse |
| WHOIS | `whois` — domain/IP registration |
| Subdomain Finder | subdomain enumeration via DNS |
| HTTP Inspector | headers, tech fingerprint, security-header grade, cookie flags |
| SSL/TLS Inspector | `openssl s_client` — cert, chain, expiry, protocol, cipher |
| Hash Toolkit | MD5/SHA-1/256/512/SHA3/CRC32 + hash-type identifier |
| Encoder / Decoder | Base64/Hex/URL/HTML/Binary/ROT13/Morse + JWT decode (offline) |

Every active-recon tool requires you to tick an **authorisation** box, serialises jobs and rate-limits them, and validates the target to block command injection. These tools only **read** what a target reveals — no exploitation, flooding or password attacks.

## Security design
Sandboxed renderers, no Node access, strict CSP, IPC only from the app's own UI. Electron fuses: RunAsNode / NODE_OPTIONS / `--inspect` disabled, app loads only from an integrity-checked asar, cookies encrypted. Vault files are unreadable without the master password and tamper-detected (GCM). One-click Panic. No telemetry.

## Honest limits
No software is 100% safe. Free VPN/proxy servers are run by strangers who can see which sites you visit (not page contents, thanks to HTTPS) — use Tor or a trusted provider for sensitive work. VPN Gate servers only offer the older AES-128-CBC cipher, which also turns off OpenVPN's faster "data channel offload".

## VPN (tested live with OpenVPN 2.7.9 + GUI 11.67)
Pick a server → Connect. CrbHub writes a sanitised config (`%USERPROFILE%\OpenVPN\config\CrbHub-VPN.ovpn`), hands it to OpenVPN GUI and follows OpenVPN's own log, so the status shows "connected" only when the tunnel is really up, plus the real error if a server fails. Hardening added to every config: server-certificate check (`remote-cert-tls server`), DNS only through the tunnel, IPv6 routed into the tunnel and dropped (no IPv6 leak), one clean default route. Closing CrbHub with the VPN on asks whether to keep it; a kept connection is picked up again on the next start. On SSDs, shredding can't guarantee every old copy is gone (keep BitLocker on). Screen size and time zone remain visible to sites.

## Tests
`npm test` — unit checks (config sanitizer, encryption + tamper detection, proxy parsing, shredder guards, host-validation injection blocks, hash identification, CRC32, header grading). `npx electron test/snapshot.js <dir>` — drives every tool end to end.
