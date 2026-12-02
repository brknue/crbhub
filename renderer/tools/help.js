'use strict';
// The "?" Help centre. Pick any tool and read, in plain words: what it does, how to use it,
// how to read what it shows you, and what (if anything) leaves your PC.
(() => {
  // Plain-language guide for every tool. Keyed by tool id.
  const GUIDE = {
    home: {
      tag: 'The menu',
      what: 'The front page. Every tool lives here, grouped by what it is for. Click a tile to open that tool in its own tab.',
      use: ['Click any tile to open it.', 'Opened tools appear as tabs along the top — click a tab to jump back to it.', 'The ◉ My data button (top-right) works inside every tool and shows what the outside world can see about you right now.'],
      read: ['Nothing to read here — it is just the launcher.'],
      privacy: 'Nothing leaves your PC from this page.',
    },
    browser: {
      tag: 'Private web browser',
      what: 'A web browser built for privacy. It blocks trackers, forces HTTPS, hides your browser fingerprint, strips third-party cookies and can route through a VPN, proxy or Tor.',
      use: ['Type a web address or a search and press Enter.', 'The shield button opens privacy toggles for this session.', 'Use the VPN or routing tools first if you want to hide your IP as well.'],
      read: ['The green "HTTPS" label means the connection to the site is encrypted.', 'If a page is blocked, CrbHub tells you why (tracker, insecure, or kill-switch).', 'Open ◉ My data to see the site\'s cookies, trackers and your fingerprint.'],
      privacy: 'Browsing happens in an isolated, in-memory session that is wiped when you close it. Nothing is saved to disk unless you ask.',
    },
    vpn: {
      tag: 'Free VPN',
      what: 'Connects you through a free public VPN server so websites and apps see the VPN\'s location instead of your home connection.',
      use: ['Pick a server from the list (sorted by speed and country).', 'Click Connect and wait for the badge to turn to Connected (about 10 seconds).', 'Click Disconnect to go back to your normal connection.'],
      read: ['Connected badge + a VPN IP in "Check my IP" means it is working.', 'IPv6 and WebRTC leak guards are shown — all should say protected.', 'If it says error, try another server; free servers come and go.'],
      privacy: 'These are free community servers — good for hiding your IP, but do not treat them as trusted for highly sensitive traffic. CrbHub hardens every connection (no DNS or IPv6 leaks).',
    },
    monitor: {
      tag: 'Connection Monitor',
      what: 'Shows every network connection to and from your PC in real time, alerts you when something connects IN to you, and can record the raw packets.',
      use: ['Live connections: watch who your PC is talking to. Click any IP for full details.', 'Incoming calls: anything that connects to you shows here with the caller\'s IP.', 'Packet capture: pick a duration and press Start (Windows will ask for admin "Yes").'],
      read: ['Incoming = someone connected to you; Outgoing = your apps reaching out.', 'Open doors = ports where your PC waits for callers; risky ones are flagged.', 'In a capture: you see who sent data, site names and DNS, but HTTPS contents stay encrypted.'],
      privacy: 'Everything is read from your own PC. IP lookups (country/provider) query a public service for that IP only — never your data.',
    },
    vault: {
      tag: 'Password vault',
      what: 'An encrypted store for passwords and secrets, locked behind one master password.',
      use: ['Set a strong master password the first time (you cannot recover it if lost).', 'Add entries; they are encrypted the moment you save.', 'It auto-locks after inactivity or when you hit Panic.'],
      read: ['Locked = contents are encrypted and unreadable. Unlocked = you can view/copy.', 'Copied passwords clear from the clipboard automatically.'],
      privacy: 'Encrypted with AES-256 using a key derived from your master password (scrypt). Stored only on your PC. Nobody — not even CrbHub — can read it without the master password.',
    },
    notes: {
      tag: 'Encrypted notes',
      what: 'Private notes, encrypted the same way as the vault.',
      use: ['Unlock with your master password, write notes, they save encrypted.'],
      read: ['Same lock/unlock idea as the vault.'],
      privacy: 'AES-256 encrypted, stored only on your PC.',
    },
    shredder: {
      tag: 'File shredder',
      what: 'Permanently destroys a file by overwriting it several times, so it cannot be recovered — unlike the Recycle Bin.',
      use: ['Pick a file.', 'Confirm (this cannot be undone).', 'It overwrites the file\'s data, then deletes it.'],
      read: ['A success message means the file was overwritten and removed.'],
      privacy: 'Runs entirely on your PC. Note: on SSDs, wear-levelling means overwrite is best-effort — for whole-drive certainty use the drive-wipe tool (coming soon).',
    },
    speed: {
      tag: 'Speed test',
      what: 'Measures your internet download speed and latency against Cloudflare.',
      use: ['Press Start and wait a few seconds.'],
      read: ['Higher Mbps = faster. Lower ping (ms) = more responsive.'],
      privacy: 'Only talks to Cloudflare\'s speed endpoint; sends no personal data.',
    },
    scan: {
      tag: 'Port scanner',
      what: 'Checks which network ports are open on a machine you own or are allowed to test.',
      use: ['Enter a host, tick the authorisation box, press Run.', 'It tries common ports and grabs any service banner.'],
      read: ['Open = something is listening. Closed/filtered = nothing reachable.', 'Banners hint at what software is running.'],
      privacy: 'Only test systems you own. CrbHub reads what a service reveals — it never attacks.',
    },
    ping: {
      tag: 'Ping',
      what: 'Checks if a host is reachable and how long replies take.',
      use: ['Enter a host and Run.'],
      read: ['Replies with low ms = reachable and fast. Timeouts = unreachable or blocking ping.'],
      privacy: 'A standard reachability check; no personal data sent.',
    },
    trace: {
      tag: 'Traceroute',
      what: 'Shows the path (the hops/routers) your traffic takes to reach a host.',
      use: ['Enter a host and Run. It stops early if the target stays silent.'],
      read: ['Each line is one hop closer to the target, with its response time.'],
      privacy: 'Reveals the network path only; no personal data.',
    },
    dns: {
      tag: 'DNS lookup',
      what: 'Looks up a domain\'s DNS records (A, AAAA, MX, TXT, etc.).',
      use: ['Enter a domain and Run.'],
      read: ['A/AAAA = server IPs, MX = mail servers, TXT = policies like SPF.'],
      privacy: 'Uses encrypted DNS; the query is for the domain you typed only.',
    },
    whois: {
      tag: 'WHOIS',
      what: 'Shows registration info for a domain or IP (owner, dates, network).',
      use: ['Enter a domain or IP and Run.'],
      read: ['Look for registrar, creation/expiry dates, and the owning network (for IPs).'],
      privacy: 'Public registry data only.',
    },
    subs: {
      tag: 'Subdomain finder',
      what: 'Discovers subdomains of a domain from public certificate records.',
      use: ['Enter a domain you own/are allowed to test, and Run.'],
      read: ['A list of hostnames seen in public certificate logs.'],
      privacy: 'Reads public certificate transparency data; sends no personal data.',
    },
    http: {
      tag: 'HTTP inspector',
      what: 'Shows the raw response headers and details a website returns.',
      use: ['Enter a URL and Run.'],
      read: ['Status code (200 ok, 404 missing), server software, and security headers.'],
      privacy: 'Fetches the page headers; no personal data sent.',
    },
    tls: {
      tag: 'TLS/SSL inspector',
      what: 'Examines a site\'s HTTPS certificate and encryption settings.',
      use: ['Enter a domain and Run.'],
      read: ['Certificate issuer, validity dates, and a grade for the encryption strength.'],
      privacy: 'Reads the public certificate the site presents.',
    },
    hash: {
      tag: 'Hash toolkit',
      what: 'Computes MD5/SHA/CRC hashes of text, and identifies an unknown hash type.',
      use: ['Type text to hash, or paste a hash to identify it.'],
      read: ['A hash is a fixed fingerprint of the input; compare two to check they match.'],
      privacy: 'All hashing happens on your PC — nothing is sent anywhere.',
    },
    encoder: {
      tag: 'Encoder / decoder',
      what: 'Converts text between Base64, Hex, URL, Binary, Morse, ROT13, and decodes JWTs.',
      use: ['Pick an operation, type input, read the output.'],
      read: ['Output updates live. "Use output as input" chains operations.'],
      privacy: 'Fully offline — nothing leaves your PC.',
    },
    // ---- new offline tools ----
    pwgen: {
      tag: 'Password generator',
      what: 'Creates strong, truly random passwords using your PC\'s secure random generator.',
      use: ['Choose a length and which character types to include.', 'Click the shuffle button for a new one, then Copy.'],
      read: ['The strength bar and "time to crack" tell you how strong it is.', 'More length and more character types = exponentially stronger.'],
      privacy: 'Generated locally with a cryptographic random source. Never sent or stored anywhere.',
    },
    passphrase: {
      tag: 'Passphrase generator',
      what: 'Builds memorable passphrases from random real words (e.g. Brave-Otter-Lamp-42) — easier to remember, still strong.',
      use: ['Pick how many words.', 'Toggle capitals, a number and the separator.', 'Copy the one you like.'],
      read: ['More words = more security. The bits number is the real strength; 60+ bits is strong.'],
      privacy: 'Words are picked locally from a built-in list with a secure random source. Nothing leaves your PC.',
    },
    pwcheck: {
      tag: 'Password strength checker',
      what: 'Estimates how strong a password is and what weakens it — without ever sending it anywhere.',
      use: ['Type or paste a password (it is masked).', 'Read the score and the warnings.'],
      read: ['Green = strong. The notes point out short length, common patterns, repeats or dictionary words.', '"Time to crack" assumes a fast offline attacker.'],
      privacy: 'The check is 100% local. The password never leaves the app and is not saved. (For a breach check, the Breach tool uses privacy-preserving k-anonymity.)',
    },
    totp: {
      tag: '2FA authenticator',
      what: 'Generates the 6-digit two-factor codes (like Google Authenticator) from a secret key.',
      use: ['Paste the secret key a site gives you when setting up 2FA (the "manual entry" / base32 code).', 'The current code shows, with a countdown ring until it refreshes.', 'Copy it into the site.'],
      read: ['The code changes every 30 seconds — the ring shows time left.', 'It matches what any standard authenticator app would show.'],
      privacy: 'Codes are computed on your PC from the secret you paste. Nothing is sent. Secrets are kept only in memory for the session unless you save them to the vault.',
    },
    uuid: {
      tag: 'UUID & token generator',
      what: 'Creates unique IDs (UUID v4) and random secure tokens / API keys / hex strings.',
      use: ['Pick a type and how many you need.', 'Copy one or copy all.'],
      read: ['Each value is unique and unguessable.'],
      privacy: 'Generated locally with a cryptographic random source.',
    },
    json: {
      tag: 'JSON formatter',
      what: 'Tidies, validates and minifies JSON, and shows exactly where an error is.',
      use: ['Paste JSON.', 'Use Format (pretty) or Minify.'],
      read: ['Valid JSON becomes neatly indented. An error shows the line/position of the problem.'],
      privacy: 'Parsed entirely in the app — nothing is sent.',
    },
    regex: {
      tag: 'Regex tester',
      what: 'Tests a regular expression against your text and highlights every match live.',
      use: ['Type a pattern and flags, then paste test text.', 'Matches are highlighted; capture groups are listed.'],
      read: ['Highlighted spans are matches. The list shows each match and its groups.'],
      privacy: 'Runs locally in the app.',
    },
    diff: {
      tag: 'Text compare',
      what: 'Compares two blocks of text and shows exactly what was added, removed or changed, line by line.',
      use: ['Paste the original on the left and the new version on the right.', 'The result shows the differences.'],
      read: ['Removed lines are marked −, added lines +, unchanged lines are plain.'],
      privacy: 'Comparison happens entirely on your PC.',
    },
    time: {
      tag: 'Time & epoch converter',
      what: 'Converts between human dates and Unix timestamps, across time zones.',
      use: ['Paste a timestamp (seconds or milliseconds) or pick a date.', 'Read the equivalents.'],
      read: ['Shows the same instant as Unix seconds, milliseconds, UTC and your local time.'],
      privacy: 'All conversion is local.',
    },
    unicode: {
      tag: 'Hidden-character detector',
      what: 'Finds invisible or deceptive characters in text — zero-width spaces, right-to-left overrides, and look-alike (homoglyph) letters used in phishing links.',
      use: ['Paste text or a suspicious link/address.', 'It flags anything hidden or disguised.'],
      read: ['Flagged characters are listed with what they are and why they are suspicious.', 'A clean result means no hidden or look-alike characters were found.'],
      privacy: 'Checked entirely on your PC — nothing is sent.',
    },
    eml: {
      tag: 'Email header analyzer',
      what: 'Reads the raw headers of an email and traces where it really came from — useful for spotting spoofed or phishing mail.',
      use: ['In your mail app, open the message\'s "original" / "raw" / "show headers" view and copy it all.', 'Paste it here.'],
      read: ['It lists each hop the mail took, the real sending server, and whether SPF/DKIM/DMARC (anti-spoofing checks) passed.', 'Fails or a mismatch between "From" and the sending server are red flags.'],
      privacy: 'Parsed entirely on your PC. The email content is not sent anywhere.',
    },
    steg: {
      tag: 'Image steganography',
      what: 'Hides a secret text message inside an ordinary-looking image, and reveals messages hidden the same way.',
      use: ['Hide: load an image, type your message, download the new image (it looks identical).', 'Reveal: load an image that has a hidden message to read it back.'],
      read: ['A hidden message is written into the tiny colour values of pixels — invisible to the eye.', 'Only someone using this tool (or the same method) can extract it.'],
      privacy: 'Everything happens in the app on your PC. This hides a message in plain sight; for real secrecy, encrypt the message first (use the vault or the encoder).',
    },
    // ---- system & files ----
    checksum: {
      tag: 'Checksum verifier',
      what: 'Computes a file\'s fingerprint (MD5/SHA-1/SHA-256) so you can confirm a download is genuine and wasn\'t corrupted or tampered with.',
      use: ['Click "Choose file & compute" and pick the file.', 'Copy the expected hash from the download page and paste it into the verify box.'],
      read: ['MATCH (green) = the file is exactly what the publisher released.', 'NO MATCH (red) = the file is different — corrupted, incomplete, or altered. Don\'t trust it.'],
      privacy: 'The file is read only on your PC; nothing is uploaded.',
    },
    filecrypt: {
      tag: 'File encryptor',
      what: 'Locks any file with a password so only that password can open it (AES-256 encryption).',
      use: ['Type a password, then "Encrypt a file" and pick the file — a locked .crbenc copy is saved.', 'To open it later: enter the password and "Decrypt a file".'],
      read: ['After encrypting you get a .crbenc file you can safely back up or email.', 'Decrypting restores the exact original.'],
      privacy: 'Everything happens on your PC; the password and file never leave it. There is no password recovery — forget it and the file is gone for good.',
    },
    exif: {
      tag: 'Metadata stripper',
      what: 'Removes hidden information from photos — GPS location, camera/phone model, date taken, author — before you share them.',
      use: ['Click "Choose image & clean" and pick a JPEG or PNG.', 'A cleaned copy is saved next to the original (the original is untouched).'],
      read: ['It tells you how many metadata blocks were removed and where the clean copy was saved.'],
      privacy: 'Runs entirely on your PC. Colour profiles are kept so the picture looks identical — only the hidden data is gone.',
    },
    clip: {
      tag: 'Clipboard shredder',
      what: 'Wipes whatever you last copied, so passwords and codes don\'t linger where other apps can read them.',
      use: ['Click "Clear clipboard now", or set an auto-clear timer.'],
      read: ['A confirmation shows when it was last cleared.'],
      privacy: 'Overwrites then empties the clipboard, locally. Note: Windows Clipboard History (Win+V) keeps its own copies — clear that separately.',
    },
    lan: {
      tag: 'Network scanner',
      what: 'Finds every device connected to your home Wi-Fi/network — phones, TVs, consoles, smart devices.',
      use: ['Click "Scan my network" and wait a few seconds.'],
      read: ['Each row is a device: its name, IP address, hardware (MAC) address and likely maker.', 'A device you don\'t recognise could mean someone else is on your Wi-Fi.'],
      privacy: 'Only touches your own local network — never the internet. Nothing is sent anywhere.',
    },
    audit: {
      tag: 'Security audit',
      what: 'Checks the protections built into Windows — antivirus, firewall, UAC, diagnostic data, drive encryption — and explains each in plain words.',
      use: ['Open it; the audit runs automatically. Press "Run audit" to re-check.'],
      read: ['Green ✔ = good. Amber ⚠ = worth fixing (with advice). • = couldn\'t be read (often needs admin).'],
      privacy: 'Read-only — it changes nothing and sends nothing.',
    },
    wipe: {
      tag: 'Secure drive wipe',
      what: 'Permanently erases a USB stick or SD card you own by overwriting every sector — so nothing can be recovered — before you sell or give it away.',
      use: ['Plug in the drive, press Refresh, and select it.', 'Type the drive letter and tick the box to confirm, then wipe (Windows asks for admin "Yes").'],
      read: ['A success message confirms the drive was overwritten and re-formatted.'],
      privacy: 'Only removable USB/SD drives are listed — your internal and external hard drives can never be touched here. This cannot be undone, so double-check the drive first.',
    },
    block: {
      tag: 'Ad & tracker blocker',
      what: 'Blocks known advertising and tracking servers for your whole PC at once — every browser and app — with no extra software.',
      use: ['Click "Turn on blocking" (Windows asks for admin "Yes").', 'Turn it off here anytime to remove the block cleanly.'],
      read: ['The status line shows whether blocking is on and how many domains are blocked.'],
      privacy: 'Works by pointing a built-in list of ad/tracker domains to nowhere in the Windows hosts file. Fully local; nothing phones home. It won\'t catch everything a full ad-blocker does.',
    },
  };

  registerTool({
    id: 'help',
    name: 'Help',
    icon: '❓',
    single: true,
    create(panel, api) {
      const byId = Object.fromEntries(window.NyxTools.map((t) => [t.id, t]));
      const root = h('div', { class: 'scroll' });
      panel.append(root);

      const grid = () => {
        root.replaceChildren();
        const search = h('input', { class: 'field', placeholder: 'Search tools…', style: 'max-width:340px' });
        root.append(
          h('h1', {}, '❓ Help — how everything works'),
          h('p', { class: 'sub' }, 'Pick any tool to see, in plain words, what it does, how to use it and how to read what it shows you.'),
          h('div', { class: 'row' }, search));
        const holder = h('div', {});
        root.append(holder);

        const render = (q) => {
          holder.replaceChildren();
          q = (q || '').toLowerCase();
          for (const cat of window.NyxCategories) {
            const items = cat.ids
              .filter((id) => byId[id] && GUIDE[id])
              .filter((id) => !q || byId[id].name.toLowerCase().includes(q) || (GUIDE[id].tag + ' ' + GUIDE[id].what).toLowerCase().includes(q));
            if (!items.length) continue;
            holder.append(h('h2', {}, cat.name));
            holder.append(h('div', { class: 'grid' }, items.map((id) => {
              const t = byId[id], g = GUIDE[id];
              return h('button', { class: 'card', onclick: () => detail(id) },
                h('div', { class: 'big' }, t.icon), h('b', {}, t.name), h('span', {}, g.tag));
            })));
          }
          if (!holder.childNodes.length) holder.append(h('p', { class: 'note' }, 'No tool matches that.'));
        };
        search.addEventListener('input', () => render(search.value));
        render('');
      };

      const detail = (id) => {
        const t = byId[id], g = GUIDE[id];
        root.replaceChildren();
        const sec = (title, body) => h('div', { class: 'help-sec' }, h('h2', {}, title), body);
        const list = (arr) => h('ul', { class: 'help-list' }, arr.map((x) => h('li', {}, x)));
        root.append(
          h('div', { class: 'row' }, h('button', { class: 'btn ghost', onclick: grid }, '← All tools')),
          h('div', { class: 'help-head' }, h('div', { class: 'help-ico' }, t.icon), h('div', {}, h('h1', {}, t.name), h('p', { class: 'sub', style: 'margin:0' }, g.tag))),
          sec('What it does', h('p', { class: 'help-p' }, g.what)),
          sec('How to use it', list(g.use)),
          sec('How to read what it shows you', list(g.read)),
          sec('Privacy', h('p', { class: 'help-p priv' }, '🔒 ' + g.privacy)),
          h('div', { class: 'row', style: 'margin-top:20px' },
            byId[id] && id !== 'home' ? h('button', { class: 'btn', onclick: () => api.openTool(id) }, 'Open ' + t.name + ' →') : null));
      };

      grid();
      return {
        openGuide: detail,
        exposure() { return [{ title: 'Help', note: 'This page is a built-in guide. Nothing here touches the network or your data.' }]; },
      };
    },
  });
})();
