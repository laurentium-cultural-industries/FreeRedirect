# FreeRedirect 5.0 "Sovereign" — The Zero-Jargon Explainer for Total Beginners

> **Promise:** If you barely know the difference between an email and a text message, you will walk away from this guide actually *understanding* how email works under the hood — better than 95% of IT departments — with **side-glossary add-on boxes** explaining literally every single nerdy word right next to where it shows up.
>
> **Interactive 2-column version (with sticky side-glossary cards + clickable diff):** Open [`docs/explainer.html`](explainer.html) in any browser!
>
> **Cute animated video walkthrough (real UI clicks):** Open [`guides/hyperframes-a1-guide/watch.html`](../guides/hyperframes-a1-guide/watch.html)!

---

## Chapter 1: Think of Email Like Snail Mail (No, Seriously)

When you send an email, **two completely separate things** travel across the internet:

1. **The Envelope** (only post offices / mail servers read this — then they toss it away)
2. **The Letter Inside** (this is what actually shows up on your recipient's screen)

```
+-------------------------------------------------------------------+
|  ENVELOPE (SMTP — thrown away at delivery)                        |
|    MAIL FROM: <angela.white@example.org>                          |
|    RCPT TO:   <lexxxilow@onlyfriends.xxx>                         |
|                                                                   |
|  +-------------------------------------------------------------+  |
|  |  LETTER (RFC 5322 — what Lexxxi sees!)                      |  |
|  |  HEADERS (the top labels):                                  |  |
|  |    From: Angela White <angela.white@example.org>            |  |
|  |    To: lexxxilow@onlyfriends.xxx                            |  |
|  |    Date: Thu, 31 Dec 2026 14:00:00 -0500                    |  |
|  |    Subject: Secret Brunch Plans & VIP Pass                  |  |
|  |    Message-ID: <abc123@example.org>                         |  |
|  |                                                             |  |
|  |  BODY (the actual message):                                 |  |
|  |    Hey Lexxxi! Meet me at the penthouse lounge at 4 PM...   |  |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
```

> **SIDE GLOSSARY #1 — Basic Building Blocks**
> - **Email Address (`name@domain.com`):** Your mailbox name (`angela.white`) + the `@` sign + the post office neighborhood (`example.org`).
> - **Domain (`example.org`, `fake.domain`, `onlyfriends.xxx`):** The name of a building/neighborhood on the internet that owns DNS rules and mail servers.
> - **Header:** One of the `Label: value` lines at the very top of an email (`From:`, `To:`, `Subject:`, `Date:`). Most email apps hide 90% of headers from normal humans so you don't cry.
> - **Body:** The actual text, pictures, and attachments below the blank line after the headers.
> - **RFC 5322:** The 1970s/2008 rulebook saying "put headers first, then one blank line, then the body, and end every line with `\r\n`."
> - **SMTP (`Simple Mail Transfer Protocol`):** The truck driver that carries emails between mail servers.
> - **Envelope (`MAIL FROM` / `RCPT TO`):** The secret outside wrapper spoken between SMTP mail servers during delivery. Usually different from the `From:` / `To:` printed on the letter itself!
> - **Port (`25`, `587`, `465`, `631`, `9100`, `515`):** The specific "door number" on a server. Port `25` = server-to-server mail drop, `587` = sending mail with STARTTLS, `465` = sending mail already wrapped in TLS, `631` = IPP printers, `9100` = JetDirect printers, `515` = old LPR printers.
> - **TLS / STARTTLS:** Putting the email truck inside an armored locked tunnel so nosy Wi-Fi spies can't read your password or letter mid-trip.

---

## Chapter 2: Why Normal "Forward" & Normal "Redirect" Both Snitch on You

- **Normal Forward (`Fwd:`):** Throws away Angela's `From:` header and writes `From: madeline.marlowe@fake.domain`, pastes `-------- Forwarded Message --------`, and puts Lexi's address right inside the body. Zero stealth.
- **Normal Redirect (most add-ons):** Keeps `From: angela.white@example.org`, **BUT** slams a huge sticky note on top called the **`Resent-*` block**:
  - `Resent-From: madeline.marlowe@fake.domain`
  - `Resent-Date: Thu, 31 Dec 2026 ...`
  - `Resent-To: lexxxilow@onlyfriends.xxx`
  - *Plus* leaves behind `Received:` stamps from `mail.fake.domain`, `Delivered-To: lexi.laurent@fake.domain`, `Return-Path`, `X-Mailer`, and the old Dec 30 `Date:`!

**FreeRedirect 5.0 "Sovereign" lets you rewrite the ENTIRE letter (headers + date + body + attachments) and strip every single snitch stamp — while letting you inspect the exact bytes before they hit the wire (`preview === wire`).**

> **SIDE GLOSSARY #2 — The Snitch Headers**
> - **`Resent-*` Block (`Resent-From`, `Resent-To`, `Resent-Date`, `Resent-Message-ID`):** Optional headers invented so email apps can tattle about *who* bounced a message. Uncheck **Include `Resent-*` block** to keep them completely off the letter!
> - **`Received:` Hops:** Every post office stamps a `Received:` line at the top of the letter showing where it came from, which IP sent it, and what time it passed through. Stripping old `Received:` removes Lexi/Madeline's mail server history from the *letter* before sending.
> - **`Delivered-To:` / `X-Original-To:`:** Extra sticky notes stamped by Lexi's inbox server announcing *"Hey, this was originally delivered to `lexi.laurent@fake.domain`!"*
> - **`Return-Path:`:** A stamp showing where bounces were supposed to go during the *first* trip.
> - **`Message-ID:`:** A unique barcode like `<dec30-brunch-2026@example.org>`. If you change the body or date, FreeRedirect generates a fresh one so mail apps don't confuse it with an old message!
> - **`X-Mailer:` / `User-Agent:`:** Bragging tags showing which app originally sent the mail (like `Apple Mail`). Scrubbing them removes fingerprints.

---

## Chapter 3: DNS, SPF, DKIM, and DMARC (The Club Bouncer Explained!)

When `lexxxilow@onlyfriends.xxx`'s mail server receives an email claiming `From: angela.white@example.org`, it checks **DNS** (the internet's public phonebook) for three security badges on `example.org`:

1. **SPF (Guest List):** *"Is the IP address that just handed me this mail allowed to send mail for `example.org`?"*
2. **DKIM (Wax Seal):** *"Is there a math-locked cryptographic signature matching the public key published in `example.org`'s DNS?"*
3. **DMARC (The Club Bouncer!):** *"Hey, what should I do if SPF and/or DKIM fail or don't line up with `From: @example.org`?"*

| `example.org`'s DMARC Setting | What the Bouncer Says | What Happens to Angela → Lexi → Madeline → Lexxxi? |
| :--- | :--- | :--- |
| **DMARC OFF (no `_dmarc` record)** | *"Bouncer is on vacation! Come on in!"* | **Works!** Lexxxi's inbox receives a normal email showing **only** `From: Angela White <angela.white@example.org>`, updated date, and edited body! *(Some ultra-strict hosts like Gmail may still check SPF/reputation — see note below.)* |
| **`p=none`** | *"Write it down in a notebook, let it in anyway."* | Usually arrives in Inbox or Spam; sends a report to domain owner. |
| **`p=quarantine`** | *"Send it straight to the Spam folder!"* | Arrives, but likely lands in Junk/Spam unless aligned DKIM is present. |
| **`p=reject`** | *"Slam the door shut and bounce it!"* | Rejected unless Madeline either has a valid aligned **DKIM key for `example.org`** (Preset **A2**) or sends via `example.org`'s own SMTP server. |

> **SIDE GLOSSARY #3 — Internet Phonebook & Security Badges**
> - **DNS (`Domain Name System`):** The giant public phonebook of the internet. Ask for `example.org` and it tells you IP addresses, mail servers, and security rules.
> - **TXT Record:** A plain text sticky note published inside a domain's DNS phonebook entry. SPF, DKIM, and DMARC are all just TXT records!
> - **MX Record (`Mail Exchange`):** The DNS entry that says *"Deliver emails for `onlyfriends.xxx` to `mail.onlyfriends.xxx`."*
> - **SPF (`Sender Policy Framework`):** A TXT record listing IP addresses allowed to send mail using a domain in the SMTP **envelope** (`MAIL FROM`).
> - **DKIM (`DomainKeys Identified Mail`):** A cryptographic wax seal (`DKIM-Signature:`) stamped on the letter. FreeRedirect can generate **Ed25519** and **RSA-2048/4096** keys and sign messages offline!
> - **DMARC:** A TXT record at `_dmarc.example.org` telling receiving servers what to do if the `From:` domain doesn't match SPF or DKIM. **No `_dmarc` record = DMARC is OFF.**
> - **Alignment:** Whether the domain on the `From:` line (`example.org`) matches the domain on the SPF check or DKIM wax seal.

---

## Chapter 4: The A1 Flagship Walkthrough (Angela → Lexi → Madeline → Lexxxi)

### The Exact Scenario
- **Cast:**
  - **Angela White:** `angela.white@example.org` *(owns `example.org` with **DMARC purposefully OFF**)*
  - **Lexi Laurent:** `lexi.laurent@fake.domain` *(received Angela's original email on **Dec 30, 2026 at 12:30 PM**)*
  - **Madeline Marlowe:** `madeline.marlowe@fake.domain` *(opens the email in FreeRedirect, edits the body, updates the Date/Time to **current / Dec 31, 2026**, and redirects it)*
  - **Lexxxi Low:** `lexxxilow@onlyfriends.xxx` *(receives the final email)*
- **Question:** *"Will Lexxxi see a regular email ONLY from `angela.white@example.org` — with NO intermediary/redirecting address, NO `Resent-*` block, updated Date/Time, and edited content?"*
- **Short Answer:** **YES!!** On the message headers and body that Lexxxi sees, there is **zero** trace of `lexi.laurent`, `madeline.marlowe`, `fake.domain`, `Resent-*`, `Received:`, `Delivered-To:`, `Return-Path:`, or the old body/date!

### Real-World Caveat (Be Smart, Not Surprised!)
When Madeline's SMTP server (`mail.fake.domain`) delivers the brand-new clean letter directly to `onlyfriends.xxx`'s receiving server, **two** things still happen at the *receiving post office* (which no email app on Earth can control inside another company's building):
1. `onlyfriends.xxx`'s **own** receiving mail server will stamp **one** new `Received:` header showing *"Received from `mail.fake.domain`"* if you send through `fake.domain`'s SMTP server! Normal users in Gmail/Outlook/Apple Mail **never** see `Received:` headers — they only see `From: Angela White <angela.white@example.org>`, `To: lexxxilow@onlyfriends.xxx`, and `Date: Thu, 31 Dec 2026 14:00:00 -0500`.
2. If you want even the *raw* `Received:` hop to say `example.org` (and pass SPF/DKIM everywhere even with DMARC ON), simply pick `example.org`'s own SMTP relay (or Direct-MX with your own `example.org` IP + Ed25519 DKIM key — Preset **A2**)!

### Step-by-Step in FreeRedirect 5.0 (7 Clicks!)
1. **Right-click Angela's Dec 30 email** in Thunderbird → click **FreeRedirect**.
2. **Delivery Recipients:** Type `lexxxilow@onlyfriends.xxx` (that sets the SMTP `RCPT TO` envelope).
3. **Identity, Envelope & `Resent-*`:** Expand **`Resent-*` Block & Undisclosed Recipients** → **UNCHECK** `Include Resent-* block`! *(Optional: set `MAIL FROM Override` to `angela.white@example.org` or check `Match MAIL FROM to outgoing From:` if your relay allows it.)*
4. **Visible Headers:** Expand **Visible Headers** → click `Copy selected headers` → set:
   - `From:` → `Keep` (`Angela White <angela.white@example.org>`)
   - `To:` → `Replace` → `lexxxilow@onlyfriends.xxx`
   - `Date:` → `Replace` → `Thu, 31 Dec 2026 14:00:00 -0500` *(or your current time!)*
5. **Body Composer:** Click **`Body Editor`** → replace *"rooftop terrace"* with Madeline's new text (*"Meet me at the penthouse lounge today at 4:00 PM — VIP pass is waiting under your name."*).
6. **Tab 3 (`Crypto, DNS & Scrub`):** Check **`Strip Received:`**, **`Strip client headers (X-Mailer/User-Agent)`**, **`Strip tracking/canaries`**, and **`Regenerate Message-ID`** with domain **`example.org`**.
7. **Click `Compare / Wire Diff`!** Confirm ZERO red leaks (`lexi.laurent`, `madeline.marlowe`, `fake.domain`, `Resent-*`, `Received:`), green `Lint: OK`, then smash **Send**!

### BEFORE vs. AFTER (Real Verified Output from FreeRedirect 5.0)

**BEFORE (Angela → Lexi on Dec 30 at 12:30 PM):**
```text
Return-Path: <angela.white@example.org>
Delivered-To: lexi.laurent@fake.domain
Received: from mx.example.org (mx.example.org [203.0.113.42])
	by mail.fake.domain (Postfix) with ESMTPS id 9F4A12B01C
	for <lexi.laurent@fake.domain>; Wed, 30 Dec 2026 12:30:02 -0500
From: Angela White <angela.white@example.org>
To: Lexi Laurent <lexi.laurent@fake.domain>
Subject: Secret Brunch Plans & VIP Pass
Date: Wed, 30 Dec 2026 12:30:00 -0500
Message-ID: <dec30-brunch-2026@example.org>
X-Mailer: Apple Mail (2.3774.200.91)
X-Original-To: lexi.laurent@fake.domain

Hey Lexi!
Quick note from Dec 30th at 12:30 PM: meet me at the rooftop terrace tomorrow around noon.
xo, Angela
```

**AFTER (What `lexxxilow@onlyfriends.xxx` Actually Receives — Verified by Automated Test!):**
```text
From: Angela White <angela.white@example.org>
Subject: Secret Brunch Plans & VIP Pass
Message-ID: <a865fc53a4b940dfb5834af9a973a2b8@example.org>
To: lexxxilow@onlyfriends.xxx
Date: Thu, 31 Dec 2026 14:00:00 -0500
MIME-Version: 1.0
Content-Type: text/plain; charset="UTF-8"
Content-Transfer-Encoding: quoted-printable

Hey Lexxxi!

Meet me at the penthouse lounge today at 4:00 PM =E2=80=94 VIP pass is wait=
ing under your name.

xo,
Angela
```

### Or Run It in 1 Command (Zero Clicking!)
```bash
python3 cli/freeredirect_cli.py workflow workflows/a1-angela-to-lexxxilow-stealth-redirect.json
```

---

## Chapter 5: What Else Can FreeRedirect Do? (With Side Glossary!)

| Feature | What It Means in Human English |
| :--- | :--- |
| **Surgical MIME CRUD** | Open a single email like a Swiss-army knife: swap one attachment, fix a typo in the HTML part, inspect raw bytes in hex, or delete a broken inline image without touching anything else. |
| **Canary & EXIF Scrubber** | Strips invisible tracking pixels, `utm_` spy links, sneaky invisible Unicode watermarks, GPS camera coordinates in photos, and hidden author names in Word/Excel/PowerPoint files. |
| **DNS Studio** | Build, test, and simulate SPF, DMARCbis (`RFC 9989`), DKIM keys, DANE TLSA, MTA-STS, and parse DMARC XML reports — using your own DNS server (zero spying). |
| **Printers, Scanners & Fax** | Send emails straight to office printers (IPP/IPPS, JetDirect 9100 PJL/PCL5/PostScript/ZPL labels, LPR 515), scan via AirScan/eSCL, or fax via RFC 3192/T.37/HylaFAX/Phaxio/Telnyx/SRFax/InterFAX! |
| **Legacy Mail Time Machine** | Decode Outlook `winmail.dat` (TNEF), Unix `uuencode`/`uudecode`, RFC 934 digests, `mboxrd` archives, and 7-bit ASCII. |
| **10 Premade Workflows** | Durable multi-step recipes with retries, checkpoints, and optional pause-for-approval gates (`workflows/`). |
| **29-Tool MCP Server** | Lets AI assistants (Claude, Cursor, Antigravity, Gemini, local Ollama) run FreeRedirect tools cleanly without touching your send button unless you say `dry_run: false`. |

> **SIDE GLOSSARY #4 — Extra Geek Words Decoded**
> - **MIME:** The packaging system that lets one email hold plain text + pretty HTML + PDFs + cat photos all inside the same letter.
> - **Base64 / Quoted-Printable:** Ways of spelling binary files (like PDFs or emojis like `—`) using only safe keyboard characters so grumpy old mail servers don't scramble them.
> - **EXIF:** Hidden sticky notes cameras glue onto photos (exact GPS spot, phone model, timestamp).
> - **Tracking Pixel / Canary:** A microscopic 1×1 invisible image or sneaky zero-width Unicode character that rats out when/where you opened an email.
> - **TNEF (`winmail.dat`):** Microsoft Outlook's weird proprietary zip-like wrapper that hides real attachments from normal email apps.
> - **XPI:** Just a `.zip` file renamed to `.xpi` that Thunderbird installs as an add-on!
> - **Thunderbird ESR vs Release:** **ESR** (`153.9.0esr`) unlocks FreeRedirect's superpowers (raw TCP sockets, Tor/SOCKS5, Direct-MX, local MFP SMTP bridge, Watch Folder). **Release** (`162.0`) runs FreeRedirect in pure WebExtension mode (HTTPS/JMAP/Graph/ACS/IPP/eSCL/Fax/DoH).
> - **Localhost (`127.0.0.1`):** Fancy word for *"this exact computer right here — nobody on the internet can reach it."*
> - **Unix Socket (`daemon.sock`):** A private local-only intercom pipe locked to your user account (`chmod 0600`) so your CLI/AI talks to Thunderbird securely.
> - **MCP Server (`Model Context Protocol`):** A universal USB-plug standard that lets AI apps safely call FreeRedirect's 29 tools.
> - **Durable Workflow:** A recipe that remembers which steps already succeeded (`checkpoint`) and can pause to ask you *"Look good before I send?"* before continuing.

---

## Chapter 6: Installing on macOS (Literally One Double-Click)

1. Download or unzip the FreeRedirect folder on your Mac.
2. Double-click **`Install FreeRedirect (macOS).command`**.
   - *(If macOS Gatekeeper pops up saying "unidentified developer", just **right-click** the file → click **Open** → click **Open**.)*
3. Restart Thunderbird (`Cmd + Q`, then reopen it).
4. Done! FreeRedirect is installed, quarantine-cleaned, and ready to rock.
