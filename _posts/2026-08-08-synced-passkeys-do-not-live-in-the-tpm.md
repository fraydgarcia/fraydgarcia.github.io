---
redirect_from:
  - /research/la-passkey-sincronizada-no-vive-en-el-tpm/
layout: research
title: "The synced passkey doesn't live in the TPM"
date: 2026-08-08
lang: en
author: "Fray García"
image: "/assets/img/og/synced-passkeys-do-not-live-in-the-tpm.png"
cover_motif: "key"
lead: "Unit 42 has published three attacks against Google's synced passkeys that work from an unprivileged user account. The research describes how they're stolen; it says almost nothing about how they're detected. This is the second part: three Sigma rules and the telemetry they need to be of any use."
description: "Defensive analysis of the Pass-ta-key, Silver and Golden attacks against Chrome's synced passkeys: what the TPM really protects, why the relying party can't warn you, and three Sigma rules to detect the theft from the endpoint."
stack: "Sigma · Sysmon · WebAuthn/FIDO2 · Windows Event Logs · Chrome"
toc:
  - title: "Introduction"
    id: introduccion
  - title: "What the TPM really protects"
    id: que-protege-el-tpm
  - title: "The three attacks, in terms of what matters for detection"
    id: los-tres-ataques
    children:
      - title: "Pass-ta-key: signing without ever holding the key"
        id: pass-ta-key
      - title: "Silver: registering your own verification key"
        id: silver
      - title: "Golden: the master key in memory"
        id: golden
  - title: "Why the service won't warn you"
    id: signcount
  - title: "Detection on the endpoint"
    id: deteccion
    children:
      - title: "Rule 1 — reading the passkey files"
        id: regla-lectura
      - title: "Rule 2 — deleting the enclave state"
        id: regla-borrado
      - title: "Rule 3 — reading Chrome's memory"
        id: regla-memoria
      - title: "What to do about false positives"
        id: falsos-positivos
      - title: "How these three rules are evaded"
        id: evasion
  - title: "What carries over to a corporate deployment"
    id: corporativo
  - title: "Conclusions"
    id: conclusiones
  - title: "Limitations"
    id: limitaciones
  - title: "References"
    id: referencias
---

## Introduction {#introduccion}

The sales pitch for passkeys is that the private key never leaves the device, so there's nothing to
steal. That's true for a hardware-bound passkey. For a **synced** passkey — the one Google stores in
your account so it shows up on your phone, your laptop and your home computer — it isn't entirely
true, and that difference is what Unit 42 turned, on 3 August, into three named attacks:
*Pass-ta-key*, *Silver Pass-ta-key* and *Golden Pass-ta-key*.

None of the three needs administrator privileges. None needs the user to unlock the machine or click
on anything. In other words: they fall within what any infostealer arriving via a trojanised
installer already does today.

Unit 42's research is well done and very detailed on the attack side. On the side of whoever has to
notice, it boils down to one line: *monitor for anomalous passkey use with your endpoint security
agent*. That isn't a detection, it's a wish. This article tries to close that gap: which specific
event is left behind, which rule catches it, and — the uncomfortable part — which telemetry has to be
switched on beforehand, because with a freshly installed Sysmon two of these three attacks leave no
trace.

## What the TPM really protects {#que-protege-el-tpm}

It's worth separating two keys that get confused constantly, because that confusion is the source of
the whole false sense of security.

The **device identity key** is indeed backed by the TPM. Chrome generates it, the chip wraps it with a
key that never leaves the hardware and Chrome stores the wrapped blob in a file,
`passkey_enclave_state`. Only that machine can unwrap it. So far, so good.

The **passkey's private key** isn't there. It's encrypted inside Chrome's sync database, as
`WebauthnCredentialSpecifics` records in proto format:

```text
%LocalAppData%\Google\Chrome\User Data\<Perfil>\Sync Data\LevelDB
```

That file can be read without being an administrator. Although the private keys are encrypted, the
rest isn't: which services use a passkey, with which username and which credential identifiers. For
an attacker who doesn't yet know where to aim, that's already a map.

<figure>
<svg viewBox="0 0 900 450" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Diagram: the device identity key is sealed in the TPM, while the wrapped blob, the sync database holding the passkey keys and the Security Domain Secret in memory all fall within reach of an unprivileged process">
  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">
    <text x="88" y="26">INSIDE THE TPM</text>
  </g>
  <rect x="88" y="38" width="380" height="72" fill="none" stroke="#B5532F" stroke-width="1.5"/>
  <text x="106" y="70" font-family="'Instrument Sans', sans-serif" font-size="13" font-weight="600" fill="#141413">Device identity key</text>
  <text x="106" y="92" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">GENERATED AND SEALED BY THE HARDWARE</text>
  <text x="488" y="76" font-family="'Instrument Sans', sans-serif" font-size="12" fill="#3D3D3A">The only piece the hardware truly protects.</text>

  <line x1="278" y1="110" x2="278" y2="170" stroke="#C9C6BA" stroke-width="1"/>
  <path d="M274,168 L278,176 L282,168 Z" fill="#A3A196"/>
  <text x="292" y="134" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">CHROME STORES IT WRAPPED</text>

  <rect x="76" y="140" width="794" height="250" fill="none" stroke="#DEDCD1" stroke-width="1" stroke-dasharray="3 4"/>
  <text x="856" y="160" font-family="'JetBrains Mono', monospace" font-size="10" fill="#B5532F" text-anchor="end">REACH OF UNPRIVILEGED MALWARE</text>

  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">
    <text x="88" y="164">ON DISK</text>
  </g>
  <rect x="88" y="176" width="370" height="88" fill="none" stroke="#DEDCD1" stroke-width="1"/>
  <text x="106" y="206" font-family="'JetBrains Mono', monospace" font-size="13" fill="#141413">passkey_enclave_state</text>
  <text x="106" y="228" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">IDENTITY KEY BLOB</text>
  <text x="106" y="248" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">IMPORTED, AND THE TPM SIGNS ON REQUEST</text>

  <rect x="486" y="176" width="370" height="88" fill="none" stroke="#DEDCD1" stroke-width="1"/>
  <text x="504" y="206" font-family="'JetBrains Mono', monospace" font-size="13" fill="#141413">Sync Data\LevelDB</text>
  <text x="504" y="228" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">WebauthnCredentialSpecifics</text>
  <text x="504" y="248" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">KEYS ENCRYPTED · SERVICES IN CLEAR</text>

  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">
    <text x="88" y="296">IN THE CHROME PROCESS'S MEMORY</text>
  </g>
  <rect x="88" y="308" width="470" height="64" fill="none" stroke="#DEDCD1" stroke-width="1"/>
  <text x="106" y="338" font-family="'Instrument Sans', sans-serif" font-size="13" font-weight="600" fill="#141413">Security Domain Secret · 32 bytes</text>
  <text x="106" y="358" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">DECRYPTS EVERY PASSKEY IN THE ACCOUNT</text>
  <text x="580" y="334" font-family="'Instrument Sans', sans-serif" font-size="12" fill="#3D3D3A">In clear during the</text>
  <text x="580" y="352" font-family="'Instrument Sans', sans-serif" font-size="12" fill="#3D3D3A">recovery flows.</text>

  <text x="88" y="416" font-family="'Instrument Sans', sans-serif" font-size="12" fill="#3D3D3A">The TPM stops the identity key being copied. It doesn't stop another process using it.</text>
  <text x="88" y="442" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">WHERE EACH KEY LIVES IN A SYNCED PASSKEY · CHROME ON WINDOWS</text>
</svg>
<figcaption>Only the top box is hardware-protected, and what it protects isn't the passkey: it's the device's identity. Everything inside the dashed box is within reach of a process running as the user, without elevation.</figcaption>
</figure>

And here's the detail that holds everything else up: **the TPM-wrapped blob can be used without
extracting it**. An unprivileged process loads it with `NCryptImportKey` and asks for signatures with
`NCryptSignHash`, and it's the TPM itself that signs. The key is never stolen. It's borrowed.

> The TPM guarantees the key isn't copied. It doesn't guarantee that only the right party uses it.

## The three attacks, in terms of what matters for detection {#los-tres-ataques}

I'm not going to reproduce the full chain — it's in the original article. I'll stick to what leaves a
trace.

### Pass-ta-key: signing without ever holding the key {#pass-ta-key}

The malware reads `passkey_enclave_state`, imports the blob with the Windows CNG APIs
(`NCryptOpenStorageProvider`, `NCryptImportKey`, `NCryptSignHash`) and, with the signatures the TPM
produces, impersonates the device to Google's cloud authenticator. It opens a WebSocket mimicking
Chrome's legitimate behaviour, signs the handshake and it's inside the assertion flow.

The finishing touch depends on the other side: when the service doesn't genuinely check the *User
Verified* flag in the response, the biometric or PIN requirement becomes decorative.

**Trace:** a read of a specific file and use of CNG. The second is undetectable in practice (half of
Windows calls those APIs). The first is the signal.

### Silver: registering your own verification key {#silver}

The attacker deletes `passkey_enclave_state` or fires a `device/forget`. Chrome is forced to
re-register the device, and during that re-onboarding there's a window — the `uv_key_pending` state —
in which registering a user verification key via `device/add_uv_key` is accepted **without validating
its hardware origin**. The attacker registers their own. From then on they can authenticate from
their own machine, without the victim's device in front of them.

**Trace:** the deletion of the state file, and its immediate recreation. It's the best indicator of
the three, because the deletion is a deliberate and rare act. Bonus: the victim sees a re-registration
prompt they didn't ask for.

### Golden: the master key in memory {#golden}

During the recovery flows, the *Security Domain Secret* — 32 bytes that decrypt **all** the synced
passkeys in the account — appears in the Chrome process. It even used to show up in clear in the
`chrome://device-log/FIDO` log; Google removed that dump after responsible disclosure, but the secret
is still in memory.

They call it *Golden* by analogy with the Kerberos Golden Ticket, and the analogy holds: whoever has
it decrypts the whole set and there's no possible rotation.

**Trace:** a process that isn't Chrome opening Chrome with memory-read access. This one Sysmon does
see out of the box.

## Why the service won't warn you {#signcount}

There's a classic WebAuthn defence against cloned credentials: the signature counter. Each assertion
increments a number; if the server sees a value that goes backwards or repeats, it knows there are
two copies of the same credential in circulation.

With synced passkeys that counter comes through as a constant. Unit 42 puts it plainly: services have
limited visibility into unauthorised use of synced credentials. Google replied that keeping counters
consistent across multiple devices and platforms is hard to implement, which is true and doesn't
change the consequence.

The consequence, for defenders, is this: **relying-party-side detection is switched off by design**.
There's no server event waiting for you to correlate it. If the theft is going to show up anywhere,
it's on the endpoint, and only if it was instrumented beforehand.

## Detection on the endpoint {#deteccion}

Before the rules, the bad news that no Sysmon deployment guide says loudly enough:

**Sysmon doesn't log file reads.** Event ID 11 is creation or overwrite. Malware that merely *reads*
`passkey_enclave_state` and the sync LevelDB — which is exactly what *Pass-ta-key* does — doesn't
generate a single Sysmon event.

To see it you need two things: enable object access auditing ("Audit object access" → *File System*)
and put a SACL on those paths. Only then does Event ID 4663 appear in the Security log. Without that
prior step, Rule 1 never fires — not because it's badly written, but because there's no data.

<figure>
<svg viewBox="0 0 900 356" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Coverage matrix: Pass-ta-key leaves file reads and needs Event ID 4663 with auditing and a SACL; Silver leaves the enclave deletion and needs Sysmon 23 or 26 with the path included in the configuration; Golden leaves a read of Chrome's memory and is covered by Sysmon 10 out of the box">
  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">
    <text x="88" y="44">ATTACK</text>
    <text x="290" y="44">WHAT IT LEAVES</text>
    <text x="540" y="44">SOURCE</text>
    <text x="690" y="44">TELEMETRY</text>
  </g>
  <line x1="84" y1="58" x2="870" y2="58" stroke="#C9C6BA" stroke-width="1"/>

  <text x="88" y="92" font-family="'Instrument Sans', sans-serif" font-size="13" font-weight="600" fill="#141413">Pass-ta-key</text>
  <text x="88" y="110" font-family="'JetBrains Mono', monospace" font-size="10" fill="#B5532F">RULE 1</text>
  <text x="290" y="92" font-family="'JetBrains Mono', monospace" font-size="11" fill="#3D3D3A">Read of enclave and LevelDB</text>
  <text x="540" y="92" font-family="'JetBrains Mono', monospace" font-size="11" fill="#3D3D3A">Security 4663</text>
  <circle cx="696" cy="88" r="5" fill="none" stroke="#B5532F" stroke-width="1.5"/>
  <text x="712" y="92" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">AUDITING + SACL</text>
  <line x1="84" y1="128" x2="870" y2="128" stroke="#F0EEE6" stroke-width="1"/>

  <text x="88" y="162" font-family="'Instrument Sans', sans-serif" font-size="13" font-weight="600" fill="#141413">Silver Pass-ta-key</text>
  <text x="88" y="180" font-family="'JetBrains Mono', monospace" font-size="10" fill="#B5532F">RULE 2</text>
  <text x="290" y="162" font-family="'JetBrains Mono', monospace" font-size="11" fill="#3D3D3A">Deletion of enclave state</text>
  <text x="540" y="162" font-family="'JetBrains Mono', monospace" font-size="11" fill="#3D3D3A">Sysmon 23/26</text>
  <circle cx="696" cy="158" r="5" fill="none" stroke="#B5532F" stroke-width="1.5"/>
  <text x="712" y="162" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">PATH IN THE CONFIG</text>
  <line x1="84" y1="198" x2="870" y2="198" stroke="#F0EEE6" stroke-width="1"/>

  <text x="88" y="232" font-family="'Instrument Sans', sans-serif" font-size="13" font-weight="600" fill="#141413">Golden Pass-ta-key</text>
  <text x="88" y="250" font-family="'JetBrains Mono', monospace" font-size="10" fill="#B5532F">RULE 3</text>
  <text x="290" y="232" font-family="'JetBrains Mono', monospace" font-size="11" fill="#3D3D3A">Read of chrome.exe memory</text>
  <text x="540" y="232" font-family="'JetBrains Mono', monospace" font-size="11" fill="#3D3D3A">Sysmon 10</text>
  <circle cx="696" cy="228" r="5" fill="#B5532F"/>
  <text x="712" y="232" font-family="'JetBrains Mono', monospace" font-size="10" fill="#141413">OUT OF THE BOX</text>
  <line x1="84" y1="268" x2="870" y2="268" stroke="#C9C6BA" stroke-width="1"/>

  <circle cx="92" cy="298" r="5" fill="none" stroke="#B5532F" stroke-width="1.5"/>
  <text x="108" y="302" font-family="'Instrument Sans', sans-serif" font-size="12" fill="#3D3D3A">Must be enabled beforehand: two of the three attacks leave no trace with the default configuration.</text>
  <text x="88" y="340" font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">ENDPOINT DETECTION COVERAGE · CHROME ON WINDOWS</text>
</svg>
<figcaption>What decides whether a rule is useful isn't the rule, it's whether the source exists. The filled circle marks the only signal available without touching anything; the two hollow ones require configuration work up front.</figcaption>
</figure>

### Rule 1 — reading the passkey files {#regla-lectura}

```yaml
title: Read of Chrome passkey state by a process other than the browser
id: 95a71ddb-fca0-4d27-9b20-c3741d84ed5b
status: experimental
description: |
  Detects read access to the passkey enclave state and to Chrome's sync database
  from processes other than the browser itself. It is the first move in the
  Pass-ta-key attacks described by Unit 42.
  REQUIREMENT: object access auditing enabled and a SACL on the paths.
references:
  - https://unit42.paloaltonetworks.com/passwordless-authentication-security-risks/
  - https://attack.mitre.org/techniques/T1555/003/
author: Fray García
date: 2026/08/08
tags:
  - attack.credential-access
  - attack.t1555.003
logsource:
  product: windows
  service: security
detection:
  selection_lectura:
    EventID: 4663
    AccessMask: '0x1'
  objetivo_enclave:
    ObjectName|endswith: '\passkey_enclave_state'
  objetivo_sync:
    ObjectName|contains|all:
      - '\Google\Chrome\User Data\'
      - '\Sync Data\LevelDB'
  filter_navegador:
    ProcessName|endswith:
      - '\chrome.exe'
      - '\msedge.exe'
  condition: selection_lectura and 1 of objetivo_* and not filter_navegador
falsepositives:
  - Backup and profile synchronisation tools
  - Antivirus and EDR agents scanning the browser profile
  - Profile migration utilities in corporate deployments
level: high
```

`AccessMask: '0x1'` is `ReadData`. It can be widened to `0x80` (`ReadAttributes`) to also cover the
preliminary reconnaissance, at the cost of considerably more noise.

### Rule 2 — deleting the enclave state {#regla-borrado}

This is the one I'd put first if I could only deploy one. Deleting the state file isn't a side
effect: it's the deliberate trigger for the re-onboarding the *Silver* attack needs.

```yaml
title: Deletion of Chrome passkey enclave state
id: 54e63fff-016e-4e58-b0cd-f35593d1f3f4
status: experimental
description: |
  Detects deletion of the passkey_enclave_state file, which forces Chrome to
  re-register the device. During that re-onboarding there is a uv_key_pending
  window that the Silver Pass-ta-key attack uses to register a user verification
  key controlled by the attacker.
references:
  - https://unit42.paloaltonetworks.com/passwordless-authentication-security-risks/
  - https://attack.mitre.org/techniques/T1555/003/
author: Fray García
date: 2026/08/08
tags:
  - attack.credential-access
  - attack.t1555.003
logsource:
  category: file_delete
  product: windows
detection:
  selection:
    TargetFilename|endswith: '\passkey_enclave_state'
  filter_navegador:
    Image|endswith: '\chrome.exe'
  condition: selection and not filter_navegador
falsepositives:
  - Chrome reinstallation or repair
  - Profile cleaners run by the user
  - Restoring the machine from an image
level: high
```

It covers Sysmon Event IDs 23 and 26 (`FileDelete` and `FileDeleteDetected`), provided the path is
included in the Sysmon configuration: file deletion is filtered by directory and the Chrome profile
isn't in the usual templates.

It's worth pairing it with an Event ID 11 rule on the same file: **deletion followed by recreation
within seconds** is the signature of the full cycle, and that correlation produces far fewer false
positives than either signal on its own.

### Rule 3 — reading Chrome's memory {#regla-memoria}

```yaml
title: Read access to Chrome memory from an untrusted process
id: d6e6222a-561b-4787-bd6c-ebf501d1733e
status: experimental
description: |
  Detects processes opening chrome.exe requesting PROCESS_VM_READ. It is the path
  by which the Golden Pass-ta-key attack extracts the 32-byte Security Domain Secret
  that decrypts every synced passkey in the account. The same signal covers
  classic theft of browser cookies and credentials.
references:
  - https://unit42.paloaltonetworks.com/passwordless-authentication-security-risks/
  - https://attack.mitre.org/techniques/T1555/003/
author: Fray García
date: 2026/08/08
tags:
  - attack.credential-access
  - attack.t1555.003
logsource:
  category: process_access
  product: windows
detection:
  selection:
    TargetImage|endswith: '\chrome.exe'
    GrantedAccess:
      - '0x1410'
      - '0x1010'
      - '0x1418'
      - '0x143a'
      - '0x1F3FFF'
      - '0x1FFFFF'
  filter_propio:
    SourceImage|endswith: '\chrome.exe'
  filter_seguridad:
    SourceImage|endswith:
      - '\MsMpEng.exe'
      - '\MsSense.exe'
      - '\SenseIR.exe'
  condition: selection and not 1 of filter_*
falsepositives:
  - EDR and antivirus agents not included in the filter
  - Debugging and profiling tools
  - Accessibility and desktop automation software
level: medium
```

`medium` level on purpose: without tuning it against the real estate, this rule generates noise. But
it's the only one of the three that works with a standard Sysmon install, without touching Windows
auditing.

### What to do about false positives {#falsos-positivos}

All three rules share the same tuning pattern, and there's no shortcut: run them in observation mode
first for a week or two, pull the list of source processes and decide one by one. In a managed estate
the list is short and boring — the EDR, the backup tool, the inventory agent — and whatever falls
outside that list, precisely because it's short, is what deserves a look.

The order I'd follow, from most to least cost-effective:

1. **Rule 2** (deletion). Low volume, very specific signal, no need to touch auditing.
2. **Rule 3** (memory). Works right away, and also covers cookie theft, which is a far more common
   problem than this one.
3. **Rule 1** (read). The most valuable conceptually and the most expensive: without a SACL it doesn't
   exist, and a SACL on a browser profile has to be sized before rolling it out to production.

### How these three rules are evaded {#evasion}

Writing the rule without asking how it gets bypassed is only half the job. All three have an
identifiable gap, and in all three cases the way out is the same family of technique.

**Rule 1 depends on where you put the SACL.** Auditing covers the paths you listed, not the content.
Copying the profile directory to `%TEMP%` and reading the copy leaves the original untouched: the
audited read never happens. Covering that means also watching for bulk copying of the browser profile
— Sysmon Event ID 11 on creations that reproduce the `User Data` structure.

**Rule 2 only looks at deletion.** Chrome re-registers just the same if the file is corrupted or
truncated, and truncation doesn't generate a deletion event. That's why I insisted earlier on pairing
it with Event ID 11 on the same file: the in-place modification does get recorded; deletion isn't
essential for the attacker.

**Rule 3 is evaded from the inside.** The `filter_propio` filter excludes `chrome.exe` as the source,
which is what makes it deployable and, at the same time, its blind spot: code injected into Chrome's
own process reads that memory without any `ProcessAccess` between different processes. The secondary
detection isn't memory access but injection — Sysmon Event ID 8 (`CreateRemoteThread`) and Event ID 7
for unsigned modules loaded into the browser.

The pattern repeats: each of the three is bypassed by moving one layer further in, and the answer is
always a generic behavioural rule, not a more specific one. It's an argument for deploying all three
together rather than picking the best one.

## What carries over to a corporate deployment {#corporativo}

If you run identity and you're pushing passkeys — which you should keep pushing; this isn't an
argument for going back to passwords — there are three practical takeaways.

**Not all passkeys are equal.** A hardware-bound passkey and a synced one look the same in the admin
console and have different threat models. For the accounts that really matter, synced isn't the right
level.

**User verification has to be enforced on both sides.** Asking for `userVerification =
required` at registration is useless if the *UV* flag isn't then validated in the response. That's the
service's job, not the client's, and it's where the chain breaks in the first attack.

**The endpoint is still the weak link.** This is the pattern that keeps repeating: you move the secret
to the cloud, and the attacker stops stealing the secret and steals the session or the identity of the
device that requests it instead. The AWS equivalent is identical — they don't steal your access key,
they steal temporary credentials from the metadata service. If the workstation is compromised, the
cryptography of the authentication layer stops being the problem.

## Conclusions {#conclusiones}

1. For synced passkeys, the TPM protects the device's identity, not the passkey's key. They're two
   different things and the marketing treats them as one.
2. Service-side detection is switched off de facto by the constant signature counter. Whatever is
   left is on the endpoint.
3. Of the three attacks, two leave no trace on a default Sysmon install. The cheapest and most specific
   detection is the deletion of the enclave state; the most complete requires enabling object access
   auditing with a SACL.
4. None of this is an argument against passkeys. It's an argument against "there's nothing to steal",
   which stopped being true the moment the key was synced.

## Limitations {#limitaciones}

This is defensive analysis of other people's research, not original research. The three attacks, the
paths, the CNG calls and the names of the cloud authenticator commands come from the Unit 42
publication by Arie Olshtein; I haven't reverse-engineered Chrome or reproduced any of the attacks.

What I contribute is the rules, and I need to say what guarantee comes with them: **they're reasoned
from those paths and APIs, not validated against the real attack or against captured telemetry.** I
haven't run the attack in a lab with Sysmon watching to check that they fire, nor measured their false
positive rate on a real estate. They're a starting point to test in observation mode, not
production-ready rules.

Two more clarifications about the paths. The sync database path appears in full in the original
publication; the `passkey_enclave_state` one doesn't, which is why the rules match on file name rather
than absolute path — which is also the right approach, because the profile name varies. And
everything above is Chrome on Windows: I haven't checked the behaviour on macOS, on Linux or in other
Chromium-based browsers, although the sync model suggests there's something similar.

## References {#referencias}

<ol class="refs">
<li><a href="https://unit42.paloaltonetworks.com/passwordless-authentication-security-risks/">Pass the Passkey: Attacking Synced Passkeys</a>. Arie Olshtein, Unit 42 — Palo Alto Networks, 3 August 2026.</li>
<li><a href="https://www.w3.org/TR/webauthn-3/">Web Authentication: An API for accessing Public Key Credentials, Level 3</a>. W3C.</li>
<li><a href="https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-file-system">Audit File System</a>. Microsoft Learn — configuring object access auditing and SACLs.</li>
<li><a href="https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon">Sysmon</a>. Microsoft Sysinternals — Event ID reference.</li>
<li><a href="https://sigmahq.io/">SigmaHQ</a>. Rule format specification.</li>
</ol>
