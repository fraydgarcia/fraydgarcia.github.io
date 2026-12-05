---
redirect_from:
  - /research/sshole-el-asterisco-que-abre-la-puerta/
layout: research
title: "SSHole: the asterisk that opens the door"
date: 2026-11-24
lang: en
author: "Fray García"
lead: "CVE-2026-123158 lets you in over SSH, with any password longer than 256 characters, on accounts that have no password. It affects Alpine and almost everything that uses musl without PAM. The log it leaves is a normal login: the only odd thing is that the account shouldn't be able to log in with a password at all. To detect it, looking at the log isn't enough; you have to know which accounts you have."
description: "Defensive analysis of SSHole (CVE-2026-123158): why musl's crypt() and the asterisk in /etc/shadow open up sshd without PAM, what it leaves in the logs, three Sigma rules and how to check in two commands whether an Alpine host is exposed."
stack: "CVE-2026-123158 · OpenSSH · musl · Alpine Linux · sshd · doas · Sigma · CISA KEV"
toc:
  - title: "Introduction"
    id: introduccion
  - title: "How an asterisk becomes a password"
    id: mecanismo
    children:
      - title: "The borrowed salt"
        id: sal
      - title: "musl returns an asterisk when it fails"
        id: musl
      - title: "The patch: four characters"
        id: parche
  - title: "Who is exposed"
    id: exposicion
  - title: "Why this hits small businesses"
    id: pyme
  - title: "Timeline and exploitation"
    id: calendario
  - title: "What it leaves in the logs"
    id: telemetria
  - title: "Detection"
    id: deteccion
    children:
      - title: "Rule 1 — password login on a passwordless account"
        id: regla-cuenta
      - title: "Rule 2 — failure then success"
        id: regla-secuencia
      - title: "Rule 3 — non-interactive doas"
        id: regla-doas
      - title: "How these rules are evaded"
        id: evasion
  - title: "Mitigation and checking"
    id: mitigacion
  - title: "Conclusions"
    id: conclusiones
  - title: "Limitations"
    id: limitaciones
  - title: "References"
    id: referencias
image: "/assets/img/og/sshole-the-asterisk-that-opens-the-door.png"
cover_motif: "asterisk"
---

## Introduction {#introduccion}

On 5 November OpenSSH released version **10.6p2** with a single fix, which the project itself
describes as a *critical security workaround*. The flaw, **CVE-2026-123158**, christened **SSHole** by
the person who found it, lets you log in over SSH **to an account that has no password** by typing
**any password between 257 and 1024 characters long**. You don't need to know anything about the
system. It only affects one specific combination, sshd built or configured **without PAM** on the
**musl** libc, and that combination is Alpine Linux's default. On 9 November CISA added it to KEV with
a deadline of the 12th. The [three-day]({{ '/research/cisa-deadline-from-21-days-to-3/' | relative_url }}) tier again.

What interests me about this flaw is detection. In [FortiMail]({{ '/research/fortimail-the-mail-leaves-through-the-archive/' | relative_url }})
the attacker left a new account behind, and in [PHP2Shell]({{ '/research/php2shell-you-see-the-crash-not-the-exploit/' | relative_url }})
a crashed worker. Here nothing odd is left in the log. A login via SSHole is logged exactly like a
legitimate password login: `Accepted password for alpine`. GreyNoise, which has vulnerable sensors
deployed, puts it bluntly: from the outside **you can't tell** whether a login used the bypass or a
real password.

I'll give away the conclusion: **the log line isn't enough, you need context.** The signal isn't in the
message, it's in the fact that the account **has no password** and still got in with one. Only someone
who knows which accounts they have can see that. Detecting SSHole is, first and foremost, an inventory
exercise.

## How an asterisk becomes a password {#mecanismo}

The flaw isn't in one place; it's in how three pieces fit together, each of them reasonable on its
own. I'm describing it based on the explanations from Alpine and from the researcher, Özgün Kültekin
(Wakefield), and on the OpenSSH patch diff.

### The borrowed salt {#sal}

In `/etc/shadow`, the second field of each account holds the password hash, of the form
`$6$salt$hash` for SHA-512. Accounts that **only log in with an SSH key** have no hash; on Alpine they
carry an asterisk, `*`, meaning "there's no valid password here". Since Alpine 3.16, `root` also
carries `*`, and Alpine's cloud images ship an `alpine` account set up the same way.

When sshd runs without PAM, it checks the password itself: it computes `crypt(password, salt)` and
compares the result with what's in `shadow`. For an account with `*` there's no salt to use. So sshd,
to avoid revealing through response timing which accounts have a password (the defence against the
user enumeration in CVE-2016-6210), **borrows the salt from another account** on the system that does
have a `$5$` or `$6$` hash. All it takes is for **one** user with a password to exist.

### musl returns an asterisk when it fails {#musl}

The second piece dates from 2012. musl's SHA-crypt implementation rejects keys longer than **256
bytes** (`KEY_MAX 256`). And when `crypt()` fails, musl doesn't return `NULL` like glibc does. It
returns a string that can't match any hash: **`*`** (or `x` if the salt started with `*`). The idea was
a good one: a program that doesn't check for `NULL` won't crash.

Put the pieces together and the comparison looks like this:

<figure class="diagrama">
<svg viewBox="0 0 680 236" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Bypass flow: long password, borrowed salt, musl crypt fails and returns an asterisk, which matches the asterisk in shadow">
  <rect x="2" y="20" width="150" height="56" rx="6" fill="#FFFFFF" stroke="#DEDCD1"/>
  <text x="77" y="44" text-anchor="middle" font-family="'Instrument Sans',sans-serif" font-size="12.5" fill="#141413">password of</text>
  <text x="77" y="62" text-anchor="middle" font-family="'JetBrains Mono',monospace" font-size="11.5" fill="#B5532F">257–1024 bytes</text>
  <line x1="152" y1="48" x2="196" y2="48" stroke="#B5532F" stroke-width="1.5"/>
  <polygon points="196,44 204,48 196,52" fill="#B5532F"/>
  <rect x="206" y="20" width="200" height="56" rx="6" fill="#F0EEE6" stroke="#B5532F"/>
  <text x="306" y="42" text-anchor="middle" font-family="'JetBrains Mono',monospace" font-size="11.5" fill="#141413">crypt(key, salt $6$)</text>
  <text x="306" y="62" text-anchor="middle" font-family="'Instrument Sans',sans-serif" font-size="11" fill="#5E5D59">salt borrowed from another account</text>
  <line x1="406" y1="48" x2="450" y2="48" stroke="#B5532F" stroke-width="1.5"/>
  <polygon points="450,44 458,48 450,52" fill="#B5532F"/>
  <rect x="460" y="20" width="216" height="56" rx="6" fill="#FFFFFF" stroke="#DEDCD1"/>
  <text x="568" y="42" text-anchor="middle" font-family="'Instrument Sans',sans-serif" font-size="12.5" fill="#141413">musl: key &gt; 256 → fails</text>
  <text x="568" y="62" text-anchor="middle" font-family="'Instrument Sans',sans-serif" font-size="11" fill="#5E5D59">and returns</text>
  <text x="626" y="63" text-anchor="middle" font-family="'JetBrains Mono',monospace" font-size="13" font-weight="700" fill="#B5532F">"*"</text>
  <line x1="568" y1="76" x2="568" y2="112" stroke="#B5532F" stroke-width="1.5"/>
  <polygon points="564,112 568,120 572,112" fill="#B5532F"/>
  <rect x="206" y="122" width="470" height="56" rx="6" fill="#B5532F"/>
  <text x="441" y="146" text-anchor="middle" font-family="'JetBrains Mono',monospace" font-size="13" fill="#FFFFFF">strcmp("*", "*") == 0</text>
  <text x="441" y="166" text-anchor="middle" font-family="'Instrument Sans',sans-serif" font-size="11.5" fill="#FFFFFF">the error result matches the shadow field</text>
  <rect x="2" y="122" width="150" height="56" rx="6" fill="#FFFFFF" stroke="#DEDCD1"/>
  <text x="77" y="146" text-anchor="middle" font-family="'Instrument Sans',sans-serif" font-size="12.5" fill="#141413">/etc/shadow</text>
  <text x="77" y="164" text-anchor="middle" font-family="'JetBrains Mono',monospace" font-size="11.5" fill="#B5532F">alpine:*:…</text>
  <line x1="152" y1="150" x2="204" y2="150" stroke="#B5532F" stroke-width="1.5" stroke-dasharray="4 3"/>
  <text x="2" y="208" font-family="'Instrument Sans',sans-serif" font-size="12.5" fill="#3D3D3A">glibc returns NULL on failure and the comparison never happens:</text>
  <text x="2" y="226" font-family="'Instrument Sans',sans-serif" font-size="12.5" fill="#3D3D3A">that's why Debian, Ubuntu and RHEL aren't affected.</text>
</svg>
<figcaption>The same character means two things: in <code>shadow</code>, "this account has no password"; in the output of musl's <code>crypt()</code>, "I failed". sshd compares them and they come out equal.</figcaption>
</figure>

There's one more detail that matters for detection. According to the researcher's site and Medcrypt's
independent reproduction on oss-security, the first attempt **doesn't work**: a failed attempt is
needed first, because of how sshd caches the chosen salt. In practice, the attack is **two password
attempts in a row on the same account**, the second one successful. I'll come back to this in Rule 2.

### The patch: four characters {#parche}

The OpenSSH commit (`4353fdc`, by Damien Miller) is small and the message makes the project's position
clear: they don't consider the root cause to be in OpenSSH, but they can work around it. In
`sys_auth_passwd()`, inside `auth-passwd.c`, it adds a constant and a condition before comparing:

```c
#define MIN_PASSWORD_HASH_LEN 4
...
return encrypted_password != NULL &&
    strlen(pw_password) >= MIN_PASSWORD_HASH_LEN &&
    strcmp(encrypted_password, pw_password) == 0;
```

A real hash is never shorter than four characters; `*` is one. With that, the `shadow` field can no
longer match musl's error. The rest of the diff changes how the salt and hash memory is copied and
freed (`xstrdup`, `freezero`), which is what fits with the two-attempt part.

## Who is exposed {#exposicion}

There are four conditions and all of them are needed:

| Condition | Affected value | Value that breaks the flaw |
|---|---|---|
| libc | musl | glibc / libxcrypt |
| PAM | sshd without PAM, or `UsePAM no` | `UsePAM yes` |
| `PasswordAuthentication` | `yes` (the default) | `no` |
| Target account | `*` field in `shadow` and at least one other account with a `$5$`/`$6$` hash | account locked with `!`, or no account with a hash |

Alpine is the main case: its `openssh-server` package is built without PAM. Its advisory marks **every
version it reviewed** as affected, from 3.16 to 3.24 and edge. NVD sums it up the same way: sshd before
10.6p2 on Linux with musl and without PAM. The researcher adds systems from the same family (OpenWrt,
Buildroot, Yocto) when they ship OpenSSH rather than Dropbear; Medcrypt reproduced it on a stock Yocto
image.

Alpine describes the most direct scenario: cloud images with *tiny-cloud*, from 3.18.11 to 3.24.3, ship
an `alpine` account with `*` in `shadow` and **passwordless `doas`**. You log in as `alpine` with the
bypass and move to root with `doas`. Logging in directly as root needs `PermitRootLogin yes`, which
isn't the default (`prohibit-password`), but it's worth checking.

## Why this hits small businesses {#pyme}

The natural reaction is to think nobody uses Alpine as a server. You don't need to use it on purpose.
Alpine is the base of **most small Docker images**, and the problem here is the ones that carry sshd
inside: images for giving a supplier SFTP access, "jump" containers for getting into a network, or
panubo's `docker-sshd` image, which has an open issue asking for the fixed version. Coolify, a popular
platform for self-hosting applications on your own VPS, installs OpenSSH on Alpine without disabling
passwords; there's already an open proposal to harden it.

It's the pattern I saw in the [small tourism business honeypot]({{ '/research/what-a-small-tourism-business-receives/' | relative_url }}):
exposed SSH receives login attempts from the first minute, without anyone advertising it. An SFTP
container someone set up two years ago so the accountant could upload files, published on port 22 of a
VPS, is exactly the target. Nobody remembers it, nobody updates it and, in all likelihood, nobody
collects its logs.

## Timeline and exploitation {#calendario}

<figure class="diagrama">
<ol class="cronologia">
<li><span class="crono-punto"></span><span class="crono-fecha">5 Nov</span><span class="crono-titulo">OpenSSH 10.6p2</span><span class="crono-nota">Patch, Alpine advisory and CVE</span></li>
<li class="hito"><span class="crono-punto"></span><span class="crono-fecha">5 Nov</span><span class="crono-titulo">Public exploit</span><span class="crono-nota">About four hours later</span></li>
<li class="hito"><span class="crono-punto"></span><span class="crono-fecha">7 Nov</span><span class="crono-titulo">Exploitation observed</span><span class="crono-nota">GreyNoise, on vulnerable sensors</span></li>
<li class="hito"><span class="crono-punto"></span><span class="crono-fecha">9 Nov</span><span class="crono-titulo">Added to KEV</span><span class="crono-nota">CISA, deadline the 12th</span></li>
<li class="crono-tramo">From patch to public exploit, hours. From exploit to exploitation, two days.</li>
</ol>
<figcaption>SSHole timeline according to GreyNoise's tracking and the NVD record. Unlike PHP2Shell, there was no exploitation before the patch here: publication opened the window.</figcaption>
</figure>

The CVSS 3.1 score MITRE published is **8.1**, with **high** complexity (`AC:H`). That's to be
expected: several conditions are needed that don't depend on the attacker. But CISA's record in NVD has
the part that matters: SSVC with **active** exploitation and **total** technical impact. It's another
case where the CVSS score says little about urgency, as with the [5.3 that was also a 9.8]({{ '/research/cve-2026-56164-a-5-3-that-is-also-a-9-8/' | relative_url }}).

GreyNoise's public tracking gives an idea of the scale. Out of some **170 million** SYNs to port 22 on
its sensors, it identifies only a handful of exploitation attempts, and one chain of post-access
activity between **7 and 8 November**, from a few addresses and with a Paramiko client (HASSH
`a2de0f306611e0957be704f5b0e35a82`). What was run after getting in is reconnaissance and staging, and
fits what you'd expect from an Alpine cloud image:

```text
cat /etc/os-release
id
uname -a
ps
apk add --no-cache python3
doas -n mkdir -p /opt/py3
dd if=/dev/zero of=/tmp/wtest bs=1M count=5
```

Two things worth pointing out. First, this isn't mass scanning; it's **targeted and sparse**
exploitation, which makes SSH background noise even more useful as camouflage. Second, the attacker
uses **`doas -n`**: the non-interactive option, which only works if the account can escalate without a
password. That's exactly what the `alpine` account comes with.

## What it leaves in the logs {#telemetria}

**I haven't built a lab for this article**, so I'm not showing captured lines. What follows is sshd's
standard format for these events, with documentation addresses, and it's what Alpine says to look for
in `/var/log/messages`:

```text
sshd[2481]: Failed password for alpine from 203.0.113.50 port 51734 ssh2
sshd[2481]: Accepted password for alpine from 203.0.113.50 port 51734 ssh2
```

That's all. sshd doesn't log the password length or anything about the `crypt()` failure, because from
its point of view nothing failed: the comparison succeeded. For whoever is detecting, the problem is by
design: **the malicious event and the legitimate one are identical**. What separates them is
information that isn't in the line:

| Question | Is it in the log? | Where it is |
|---|---|---|
| Does this account have a password? | no | the host's `/etc/shadow` |
| Does this account usually log in with a password or a key? | not directly | history of `Accepted password` versus `Accepted publickey` |
| Was there a failed attempt just before? | yes | the preceding `Failed password` line |
| What did it do next? | not in sshd | auditd, shell history, process telemetry |

And a warning specific to Alpine and containers: **often there is no log**. Alpine uses BusyBox's
`syslogd`, which has to be running; a container with sshd usually has no syslog at all, and sshd only
writes to standard error if it was started with `-e`. Before writing a rule, check that those lines
exist somewhere.

## Detection {#deteccion}

The three rules work with what you can realistically have: sshd's authentication log and, if you're
lucky, process telemetry. None of them detects the flaw itself; they detect **its consequences**.

| Rule | Source | What it detects | Reliability | Expected noise |
|---|---|---|---|---|
| 1 — password on a passwordless account | sshd | a login impossible under normal conditions | high, if the list is correct | none with a good inventory |
| 2 — failure then success | sshd, correlation | the two-attempt sequence | medium | users who mistype once |
| 3 — `doas -n` | processes | passwordless escalation | medium | admin scripts |

### Rule 1 — password login on a passwordless account {#regla-cuenta}

The good one. An account with `*` in `shadow` **cannot** log in with a password on a healthy system. If
it does, either the system is vulnerable and it's been used, or someone set a password on it without
you knowing. Both deserve an alert.

```yaml
title: SSH password login on an account that should only log in with a key
id: bcfcf94e-a72b-4cc0-b6cb-b178d22b4eff
status: experimental
description: |
  Detects an SSH login accepted by password on accounts that, on Alpine and other
  musl-based systems, have no password ('*' in /etc/shadow). With sshd without PAM
  and musl, CVE-2026-123158 (SSHole) allows logging into those accounts with any
  password of 257 to 1024 bytes. Extend the list with each environment's key-only
  accounts.
references:
  - https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/
  - https://www.openssh.org/releasenotes.html#10.6p2
author: Fray García
date: 2026-11-24
tags:
  - attack.initial-access
  - attack.t1078.003
  - attack.t1190
  - cve.2026-123158
logsource:
  product: linux
  service: sshd
detection:
  keywords:
    - 'Accepted password for alpine '
    - 'Accepted password for root '
  condition: keywords
falsepositives:
  - An account someone set a password on without documenting it; that needs investigating too
level: high
```

The list of accounts is the rule. `alpine` and `root` are the stock values, but **in each environment
you have to generate the real list** of key-only accounts. It comes out of one command (it's in the
mitigation section) and in a SIEM it's easier to maintain as a lookup list than inside the rule.

### Rule 2 — failure then success {#regla-secuencia}

The two-attempt sequence leaves a recognisable shape: a `Failed password` and, seconds later, an
`Accepted password` for the same account from the same IP. I use Sigma's correlation format, which
needs two named base rules:

```yaml
title: sshd rejects a password
name: sshd_failed_password
id: a9909222-2d60-4a31-852e-6ecd6d9c0230
status: experimental
logsource:
  product: linux
  service: sshd
detection:
  keywords:
    - 'Failed password for '
  condition: keywords
level: informational
---
title: sshd accepts a password
name: sshd_accepted_password
id: 41bbe853-438f-419a-95bf-d3ceb33519ad
status: experimental
logsource:
  product: linux
  service: sshd
detection:
  keywords:
    - 'Accepted password for '
  condition: keywords
level: informational
---
title: Password rejected then accepted for the same account and source
id: 6330fee3-8a6e-47b3-9097-749d8ad38ce3
status: experimental
description: |
  A password failure followed by a success within a minute, same account and same
  source IP. It is the shape of CVE-2026-123158 (SSHole) exploitation, which needs
  a failed attempt before the one that gets in. On its own, a person who mistypes
  once leaves it too; it gains value on hosts with musl and no PAM, or on accounts
  that normally log in with a key.
references:
  - https://sshhole.com/
  - https://www.openwall.com/lists/oss-security/2026/11/09/27
author: Fray García
date: 2026-11-24
tags:
  - attack.initial-access
  - attack.t1078
  - cve.2026-123158
correlation:
  type: temporal_ordered
  rules:
    - sshd_failed_password
    - sshd_accepted_password
  group-by:
    - user
    - src_ip
  timespan: 1m
falsepositives:
  - People who mistype their password once
level: medium
```

The `group-by` assumes the SIEM already extracts `user` and `src_ip` from the sshd line, which almost
every `auth.log` parser does. If not, the rule correlates nothing.

### Rule 3 — non-interactive doas {#regla-doas}

The one that covers what happens next. `doas -n` fails if the account needs a password, so an attacker
uses it to test for and exploit escalation without being prompted. On a server nobody administers with
`doas` from scripts, it's rare.

```yaml
title: Non-interactive use of doas
id: 2dafebd7-296b-40a2-9f4b-4f7fb31ad65c
status: experimental
description: |
  Detects doas run with -n (non-interactive), which only works if the account can
  escalate without a password. It is the escalation that followed exploitation of
  CVE-2026-123158 on Alpine cloud images, where the 'alpine' account has
  passwordless doas.
references:
  - https://sshole.events.greynoise.io/
author: Fray García
date: 2026-11-24
tags:
  - attack.privilege-escalation
  - attack.t1548.003
  - cve.2026-123158
logsource:
  product: linux
  category: process_creation
detection:
  selection:
    Image|endswith: '/doas'
    CommandLine|contains: ' -n '
  condition: selection
falsepositives:
  - Admin or deployment scripts that use passwordless doas
level: medium
```

It needs process telemetry (auditd with `execve` rules, or an agent such as Elastic's). In an Alpine
container with no agent, there's nothing to look at.

### How these rules are evaded {#evasion}

**Rule 1 depends on the list.** If the attacker targets a key-only account that isn't on the list — the
SFTP supplier's, a service's — it doesn't fire. That's why the list has to come from each machine's
`shadow`, not from my example.

**Rule 2 breaks if the attempts are spread out.** If the failed attempt and the good one arrive more
than a minute apart, or from different IPs, the correlation doesn't link them. Widening the window
raises the noise.

**Rule 3 doesn't see anyone who doesn't use `doas -n`.** An attacker who only reads the account's data,
or uses another route to escalate, slips underneath.

**No log, no rule.** It's the same as with PHP2Shell, but worse: containers with sshd are the most
exposed case and the one that logs least. **Nothing firing doesn't mean nothing happened.** With this
flaw, certainty isn't in the SIEM; it's in the OpenSSH version and in `sshd -T`.

## Mitigation and checking {#mitigacion}

The check fits in two commands, and it's the first thing I'd do on any Alpine host or container with
sshd. The first lists the accounts with `*` in `shadow`; the second, sshd's effective configuration:

```bash
awk -F: '$2 == "*" { print $1 }' /etc/shadow
sshd -T | grep -Ei '^(usepam|passwordauthentication|permitrootlogin) '
```

If the first returns any account and the second says `passwordauthentication yes` without
`usepam yes`, the system is exposed until it's updated. The output of the first is also the list for
Rule 1.

| Measure | What it cuts | Cost | What it leaves out |
|---|---|---|---|
| Update `openssh` (10.6p2 or Alpine's fixed package) **and restart sshd** | the whole flaw | almost none | without a restart, the old daemon keeps running |
| `PasswordAuthentication no` | the whole flaw | nobody logs in with a password | nothing, if everyone uses keys |
| Remove passwordless `doas` from the `alpine` account | escalation to root | another admin route is needed | access as `alpine` |
| `PermitRootLogin prohibit-password` or `no` | the direct bypass on root | none | other accounts with `*` |

Alpine's fixed versions, according to its advisory:

| Branch | Fixed package |
|---|---|
| edge | `10.6_p2-r0` |
| 3.24 | `10.3_p1-r2` |
| 3.23 | `10.2_p1-r1` |
| 3.22 | `10.0_p1-r11` |
| 3.21 | `9.9_p2-r1` |

For unsupported branches (3.16 to 3.20) Alpine also published packages, but a system on an unsupported
branch has bigger problems than this one. In containers, **updating the package is useless if nobody
rebuilds the image**: you have to bump the base image and redeploy.

A warning, because it's the obvious temptation: changing the `*` to `!` (locked account) stops the
flaw, but on sshd without PAM a locked account **can't log in with a key either**. If the account is
used with a key, you lock yourself out. `PasswordAuthentication no` is the clean change.

And the usual point: the patch shuts the door, it doesn't throw out whoever got in. An Alpine host with
sshd exposed between 5 November and the update needs reviewing: password logins on key-only accounts,
new keys in `authorized_keys`, new services in `/etc/init.d` and changes to `/etc/hosts`.

## Conclusions {#conclusiones}

1. SSHole isn't a memory bug or a sophisticated exploit: it's an asterisk that means two things. In
   `shadow`, "no password"; in musl's `crypt()`, "error". sshd without PAM was comparing them.
2. It only affects musl without PAM, but that combination is Alpine's, and Alpine sits underneath a huge
   number of Docker images. The risk for a small business lies in the container with sshd that nobody
   remembers.
3. The log of an SSHole login is identical to that of a legitimate login. **Detection needs context**:
   knowing which accounts have no password. Without an inventory, no rule is any use.
4. The most reliable signal is an `Accepted password` on a key-only account. The failure-then-success
   sequence and the subsequent `doas -n` are supporting signals.
5. You don't need a SIEM to know whether you're exposed: two commands are enough. Certainty lies in the
   OpenSSH version and in `sshd -T`, not in the absence of alerts.

## Limitations {#limitaciones}

**This article is an analysis of public sources, not my own lab.** I haven't reproduced the flaw.
There's a public Docker lab (`leonjza/sshhole-lab`) and repeating this analysis on it, with Elastic
collecting the logs, is the natural next step; until then, the log lines I show are **sshd's standard
format**, not events captured from an exploitation, and the IP addresses are documentation addresses.

I explain the mechanism based on Alpine's advisory, the researcher's site and the patch diff. The
detail of why two attempts are needed (the salt cache) is cited by the researcher and by Medcrypt; I
haven't verified it in the code. The exploitation data — dates, commands, HASSH — comes from GreyNoise's
tracking page, which warns that it can't confirm from the outside whether each login used the bypass or
a real password. I report them as published, without verifying them myself.

The three rules **haven't been tested against telemetry**, either lab or production, and I haven't run
them through `sigma check` for this article. Rule 2 uses Sigma's correlation format, which not every
backend converts. The `logsource` and the field names (`user`, `src_ip`) depend on how each SIEM parses
sshd's logs. They need testing in observation mode before deployment.

## References {#referencias}

<ol class="refs">
<li><a href="https://alpinelinux.org/posts/2026-11-05-openssh-password-authentication-bypass/">Security advisory: openssh-server password authentication bypass</a>. Alpine Linux, 5 November 2026.</li>
<li><a href="https://www.openssh.org/releasenotes.html#10.6p2">OpenSSH 10.6p2 release notes</a>. OpenSSH.</li>
<li><a href="https://github.com/openssh/openssh-portable/commit/4353fdc43ef646c43a8dda7025cc1a898caf1482">avoid password authn bypass (commit 4353fdc)</a>. Damien Miller, openssh-portable.</li>
<li><a href="https://nvd.nist.gov/vuln/detail/CVE-2026-123158">CVE-2026-123158</a>. NIST National Vulnerability Database.</li>
<li><a href="https://sshhole.com/">*sshole</a>. Özgün Kültekin, Wakefield.</li>
<li><a href="https://www.openwall.com/lists/oss-security/2026/11/09/27">Re: "sshole": password authentication bypass: OpenSSH + musl libc</a>. Vidya Murthy (Medcrypt), oss-security, 9 November 2026.</li>
<li><a href="https://sshole.events.greynoise.io/">SSHole (CVE-2026-123158) — exploitation tracking</a>. GreyNoise.</li>
<li><a href="https://github.com/leonjza/sshhole-lab">sshhole-lab</a>. Docker lab, leonjza.</li>
<li><a href="https://github.com/panubo/docker-sshd/issues/93">docker-sshd: CVE-2026-123158</a>. GitHub issue, 7 November 2026.</li>
<li><a href="https://github.com/coollabsio/coolify/discussions/12484">Harden Alpine SSH installation against CVE-2026-123158 (SSHole)</a>. Coolify, GitHub Discussions.</li>
<li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-123158">Known Exploited Vulnerabilities Catalog</a>. CISA.</li>
<li><a href="https://sigmahq.io/">SigmaHQ</a>. Rule and correlation format specification.</li>
</ol>
