---
redirect_from:
  - /research/fortimail-el-correo-sale-por-el-archivado/
layout: research
title: "FortiMail: the mail leaves through the archive"
date: 2026-10-06
lang: en
author: "Fray García"
image: "/assets/img/og/fortimail-the-mail-leaves-through-the-archive.png"
cover_motif: "envelope"
lead: "CVE-2026-104286 is an unauthenticated path traversal in FortiMail's IBE portal, exploited before a patch existed. The eye-catching part is the persistence via ld.so.preload. The part that's useful for detection is something else: a log line in which the attacker sets up an archive account that sends the mail to their server."
description: "Defensive analysis of CVE-2026-104286 in FortiMail: what the IBE portal is, the exploitation chain according to Fortinet's indicators, four Sigma rules built on the published log lines and why the recommended mitigation clashes with what the product is for."
stack: "CVE-2026-104286 · FortiMail · CWE-22 · CWE-158 · Sigma · Syslog · CISA KEV"
toc:
  - title: "Introduction"
    id: introduccion
  - title: "IBE is exposed by design"
    id: ibe
  - title: "The flaw, the versions and the timeline"
    id: el-fallo
    children:
      - title: "Affected versions"
        id: versiones
      - title: "Three days"
        id: calendario
  - title: "What the attacker does next"
    id: post-explotacion
  - title: "Detection"
    id: deteccion
    children:
      - title: "Rule 1 — archive account with a remote destination"
        id: regla-archivado
      - title: "Rule 2 — cron as root on /migadmin"
        id: regla-cron
      - title: "Rule 3 — Base64 exception in the IBE decrypter"
        id: regla-ibe
      - title: "Rule 4 — POST with traversal to /ibe"
        id: regla-proxy
      - title: "Indicators for a retrospective hunt"
        id: indicadores
      - title: "How these rules are evaded"
        id: evasion
  - title: "The mitigation that doesn't fit the product"
    id: mitigacion
  - title: "Conclusions"
    id: conclusiones
  - title: "Limitations"
    id: limitaciones
  - title: "References"
    id: referencias
---

## Introduction {#introduccion}

On 1 October Fortinet published **FG-IR-26-175**: a path traversal combined with a NULL byte
(CWE-22 and CWE-158) that lets an unauthenticated attacker **write arbitrary files** on FortiMail
with a crafted HTTP or HTTPS request. CVSS 9.8. The same day CISA added it to the KEV catalogue,
because it was already being exploited. It was found by Fortinet's own product security team, not
an external researcher, and when it was published there was no fixed version available.

Almost all the coverage has focused on the persistence: trojanised binaries and an
`ld.so.preload` that loads a malicious library into every process on the appliance. It's the most
eye-catching part, and for defenders it's the least useful, because almost nobody has visibility
into the file system of a closed appliance.

What can be seen is in the advisory itself. Fortinet published the **log lines** the attack
leaves behind, and one of them tells you more than all the files put together: the attacker sets up
an **archive account** with a remote destination, pointing at one of the IPs in the indicators. In
other words, they use a legitimate product feature to get the mail out.

This article comes from those lines: what they mean, four Sigma rules to detect them and why the
recommended mitigation clashes with what IBE exists for.

## IBE is exposed by design {#ibe}

**IBE** (*Identity-Based Encryption*) is FortiMail's feature for sending encrypted mail to external
recipients who don't have any special client. The recipient gets a notification, logs into a web
portal served by FortiMail itself, registers or authenticates and reads the message there.

That detail changes the threat model. An admin panel can live on a management network. **A portal
designed to be used by people outside the company has to be published on the internet**, otherwise
it's useless. The organisations that use it tend to be the ones with the most reason to encrypt
mail: healthcare, banking, law firms, public administration.

> IBE isn't exposed because of a configuration oversight. It's exposed because that's its job.

## The flaw, the versions and the timeline {#el-fallo}

The flaw is in the path handling of requests reaching IBE. A `../` sequence takes the write out of
the intended directory. The NULL byte solves the attacker's other problem: the path check and the
write to disk don't interpret the string the same way. Validation stops at the `0x00` and accepts an
innocent-looking path; the write keeps reading and ends up where the attacker wanted.

Fortinet hasn't published the exact request and I haven't reproduced it. What follows is based on
what the vendor has published: the component, the effect and what's left afterwards.

| Field | Value | Reading |
|---|---|---|
| AV — attack vector | N (network) | reachable from the internet, and IBE is there by design |
| AC — complexity | L (low) | no race conditions or unusual configuration |
| PR — privileges | N (none) | unauthenticated |
| UI — interaction | N (none) | nobody has to click |
| S — scope | U (unchanged) | the impact stays on the appliance… on paper |
| **C / I / A** | **H / H / H** | file writes as root: everything |

The scope row is the one I find least convincing. CVSS scores the appliance, but a mail gateway has
access to the entire organisation's mail and, in most deployments, an LDAP connection to the
directory. I've already written about [the limits of CVSS]({{ '/research/cve-2026-56164-a-5-3-that-is-also-a-9-8/' | relative_url }})
with another case; here it comes up again.

### Affected versions {#versiones}

| Branch | Vulnerable | Fixed in | Note |
|---|---|---|---|
| 8.0 | 8.0.0 – 8.0.1 | 8.0.2 | |
| 7.6 | 7.6.0 – 7.6.6 | 7.6.7 | |
| 7.4 | 7.4.0 – 7.4.8 | 7.4.9 | |
| 7.2 | 7.2.0 – 7.2.9 | — | **no fix in this branch**: you have to migrate to 7.4 or later |

The ranges are inclusive: 7.6.6 and 7.4.8 **are vulnerable**. I mention it because I've seen
summaries that write `< 7.6.6` and leave out precisely the last affected version of each branch.

The 7.2 branch deserves a line of its own. It won't get a patch: the way out is a branch change,
which on a production mail gateway isn't an afternoon's job. Anyone on 7.2 lives with the
mitigation longer than anyone else.

### Three days {#calendario}

<figure class="diagrama">
<ol class="cronologia">
<li class="hito"><span class="crono-punto"></span><span class="crono-fecha">1 Oct</span><span class="crono-titulo">Advisory and KEV listing</span><span class="crono-nota">Already being exploited</span></li>
<li><span class="crono-punto"></span><span class="crono-fecha">2 Oct</span><span class="crono-titulo">No fixed versions</span><span class="crono-nota">Only the mitigation is left</span></li>
<li class="hito"><span class="crono-punto"></span><span class="crono-fecha">4 Oct</span><span class="crono-titulo">CISA deadline expires</span><span class="crono-nota">Three days after listing</span></li>
<li><span class="crono-punto"></span><span class="crono-fecha">5 Oct</span><span class="crono-titulo">Advisory updated</span><span class="crono-nota">Fortinet publishes the fix</span></li>
<li class="crono-tramo">The remediation deadline expired before the patch existed.</li>
</ol>
<figcaption>Filled dots: CISA and advisory milestones. Hollow dots: the state of the patch. Between the KEV listing and the deadline there was only one real option, the mitigation.</figcaption>
</figure>

It's the **three-day** tier I described in [CISA's deadline went from 21 days to 3]({{ '/research/cisa-deadline-from-21-days-to-3/' | relative_url }}),
and it's a good example of what that means in practice: when the deadline expires before the patch,
the directive isn't asking you to patch. It's asking you to switch the feature off or isolate it.

## What the attacker does next {#post-explotacion}

Fortinet and Truesec published the files the attacker leaves on the appliance. Sorted by what they
do:

| File | Change | What it's for |
|---|---|---|
| `/data/lib/liblog.so` | added | the library injected into processes |
| `/data/etc/ld.so.preload` | added | makes the dynamic linker load that library into **every** process that starts |
| `/data/bin/webconsole` | added | trojanised binary |
| `/data/bin/mailservice` | added | trojanised binary |
| `/bin/smit` | modified | altered system binary |
| `/data/etc/httpd.conf` | modified | configuration of the appliance's web server |
| `/data/migadmin.tar.gz` | modified | package that reappears in the cron job |

`ld.so.preload` is host-level persistence: it doesn't depend on a particular service staying
vulnerable, because any new process loads the library. Applying the patch afterwards cleans up
nothing. **A FortiMail compromised before the patch is still compromised after it.**

The rest of the chain can be reconstructed from the advisory's log lines, and that's where
something nobody was looking at shows up:

<figure class="diagrama">
<div class="cadena-head"><span>Step</span><span>What the attacker does</span><span>What's left in the logs</span></div>
<ol class="cadena">
<li><span class="cadena-n">01</span><div class="cadena-que"><strong>POST to IBE with <code>../</code> and NULL byte</strong><span>Unauthenticated, from the internet</span></div><div class="cadena-log">Exception in the encryption log</div></li>
<li><span class="cadena-n">02</span><div class="cadena-que"><strong>File writes as root</strong><span><code>liblog.so</code>, <code>webconsole</code>, <code>mailservice</code></span></div><div class="cadena-log sin-rastro">Nothing in the logs</div></li>
<li><span class="cadena-n">03</span><div class="cadena-que"><strong>Persistence with <code>ld.so.preload</code></strong><span>The library enters every process</span></div><div class="cadena-log sin-rastro">Nothing in the logs</div></li>
<li><span class="cadena-n">04</span><div class="cadena-que"><strong>Cron job as root</strong><span><code>/bin/sh -c 'O=/migadmin …'</code></span></div><div class="cadena-log">System event: cron as root</div></li>
<li><span class="cadena-n">05</span><div class="cadena-que"><strong>Archive account with a remote destination</strong><span><code>remote-ip[79.141.169.187]</code> → <code>/uploads</code></span></div><div class="cadena-log">Configuration event: account created</div></li>
</ol>
<figcaption>What happens inside the appliance leaves no trace; what the attacker does with the product does. Filled dot: the step leaves a line in the FortiMail logs Fortinet has published. Hollow dot: only visible with access to the appliance's file system. Chain reconstructed from the indicators in FG-IR-26-175.</figcaption>
</figure>

This is the step 5 line published in the advisory, split over several lines for readability:

```text
type=kevent subtype=config pri=information user=admin ui=cli
module=unknown submodule=unknown
msg="Added 'archive234' to 'archive account' :
  rotation-size[50]rotation-time[1]rotation-hour[14]
  destination[remote]remote-ip[79.141.169.187]
  remote-username[archive234]remote-password[***]
  remote-directory[/uploads] (user: admin, from: cli)"
```

FortiMail's archiving exists to keep a copy of mail for legal or compliance reasons, and it can send
that copy to a remote server. The attacker creates an archive account that rotates every hour
(`rotation-time[1]`) and drops the archived mail into `/uploads` on an IP of theirs. They don't need
their own exfiltration channel, because the product already comes with one.

It's a reasonable inference from the line, not something Fortinet says in those words. But if the
goal were only persistence, that account would be superfluous.

## Detection {#deteccion}

A precondition that decides everything else: **these rules only work if FortiMail's logs leave the
appliance**. Many teams treat perimeter security appliances as boxes that protect themselves and
don't forward their events to the SIEM. In this case, on top of that, the attacker is root: whatever
stays on the local disk they can delete.

All four rules use the `key=value` fields of FortiMail's syslog (`type`, `subtype`, `ui`, `msg`).
Sigma has no official `logsource` for FortiMail, so the one I use is my own and the field mapping
depends on how each SIEM parses them.

| Rule | Step | Source | Reliability | Expected noise |
|---|---|---|---|---|
| 1 — remote archiving | 05 | `config` event | high | very low: creating an archive account is a rare change |
| 2 — cron on /migadmin | 04 | `system` event | high | almost none |
| 3 — Base64 exception in IBE | 01 | encryption log | medium | legitimate malformed IBE requests |
| 4 — POST with traversal to /ibe | 01 | proxy or WAF in front | medium | scanners; only sees the URI |

### Rule 1 — archive account with a remote destination {#regla-archivado}

The one I'd put first. It detects the attacker's purpose, not their technique, and that's why it
survives a change of exploit.

```yaml
title: FortiMail archive account created with a remote destination
id: 306995a9-7279-4b16-ab5c-7dc8cc4dc2ab
status: experimental
description: |
  Detects the creation of a FortiMail archive account that sends mail to a
  remote server. In the exploitation of CVE-2026-104286 the attacker configures
  archiving to an IP they control to take the mail out using a product feature.
references:
  - https://www.fortiguard.com/psirt/FG-IR-26-175
author: Fray García
date: 2026-10-06
tags:
  - attack.collection
  - attack.t1114
  - attack.exfiltration
  - attack.t1020
  - cve.2026-104286
logsource:
  product: fortimail
  service: event
detection:
  selection:
    type: 'kevent'
    subtype: 'config'
    msg|contains|all:
      - "to 'archive account'"
      - 'destination[remote]'
  condition: selection
falsepositives:
  - Legitimate remote archiving set-up, which should match an approved change
level: high
```

If the organisation already archives remotely, the useful version is the opposite: alert when the
`remote-ip` is **not** on the list of known archive servers. With that filter the rule goes up to
`critical`.

### Rule 2 — cron as root on /migadmin {#regla-cron}

```yaml
title: Cron execution as root referencing /migadmin on FortiMail
id: 5c370a2c-6d0f-4b82-b43e-1ffadc9a9fb6
status: experimental
description: |
  Detects a cron job run as root that references /migadmin, an indicator
  published by Fortinet for the post-exploitation of CVE-2026-104286.
references:
  - https://www.fortiguard.com/psirt/FG-IR-26-175
author: Fray García
date: 2026-10-06
tags:
  - attack.persistence
  - attack.execution
  - attack.t1053.003
  - cve.2026-104286
logsource:
  product: fortimail
  service: event
detection:
  selection:
    type: 'event'
    subtype: 'system'
    ui: 'cron'
    msg|contains|all:
      - '(root) CMD'
      - '/migadmin'
  condition: selection
falsepositives:
  - None known
level: critical
```

It depends on a single string and is therefore fragile (I cover that below, under evasion). The
general version is more valuable in the medium term: **any** `(root) CMD` with `/bin/sh -c` that
isn't in the appliance's baseline. A FortiMail has few scheduled tasks, and always the same ones.

### Rule 3 — Base64 exception in the IBE decrypter {#regla-ibe}

The advisory includes an exception from the component that decrypts IBE messages. The character
that triggers it, `0x2a`, is an asterisk, and it appears at position 0 of something that should be
Base64.

```yaml
title: Base64 decoding exception in the FortiMail IBE decrypter
id: 3dcd19f0-b8da-48ec-9031-fab63d674842
status: experimental
description: |
  Detects the BufferException from the IBE DecrypterMediaIn component with a
  Base64 error at position 0, published by Fortinet as a trace of exploitation
  attempts against CVE-2026-104286.
references:
  - https://www.fortiguard.com/psirt/FG-IR-26-175
author: Fray García
date: 2026-10-06
tags:
  - attack.initial-access
  - attack.t1190
  - cve.2026-104286
logsource:
  product: fortimail
  service: encryption
detection:
  selection:
    msg|contains|all:
      - 'IBE::DecrypterMediaIn'
      - 'BufferException'
      - 'Invalid Base64 Encoding at pos 0'
  condition: selection
falsepositives:
  - Malformed IBE requests from clients or corrupted links
level: medium
```

`medium` level on purpose: I don't know how often this exception shows up on a healthy IBE. It needs
measuring first. If it appears zero times in the baseline, it raises its own level.

### Rule 4 — POST with traversal to /ibe {#regla-proxy}

Among the mitigations, Fortinet suggests blocking `POST` requests to `/ibe` paths that contain
`../`. That tells you where to look if there's a reverse proxy or a WAF in front of the FortiMail.

```yaml
title: POST request with path traversal to the FortiMail IBE
id: 00e7f635-408e-4090-bea5-6850aab7d738
status: experimental
description: |
  Detects POST requests to /ibe paths containing path traversal sequences or an
  encoded NULL byte, the exploitation pattern of CVE-2026-104286. Intended for
  logs from a reverse proxy or WAF placed in front of the FortiMail.
references:
  - https://www.fortiguard.com/psirt/FG-IR-26-175
author: Fray García
date: 2026-10-06
tags:
  - attack.initial-access
  - attack.t1190
  - cve.2026-104286
logsource:
  category: webserver
detection:
  selection_ibe:
    cs-method: 'POST'
    cs-uri-stem|contains: '/ibe'
  selection_traversal:
    - cs-uri-stem|contains:
        - '../'
        - '..%2f'
        - '%2e%2e'
    - cs-uri-query|contains:
        - '../'
        - '..%2f'
        - '%2e%2e'
        - '%00'
  condition: all of selection_*
falsepositives:
  - Authorised vulnerability scanners run against the IBE portal
level: high
```

It has a serious limitation: an access log records the URI, not the body. If the traversal travels
in the `POST` body, this rule doesn't see it and only a WAF that inspects the body will catch it. I'm
keeping it because it's cheap and catches anyone who doesn't bother hiding it.

### Indicators for a retrospective hunt {#indicadores}

On 1 October exploitation was already under way, so the hunt has to look backwards. These are the
published indicators:

| Type | Indicator | Where to look for it |
|---|---|---|
| IP | `79.141.169.187` | perimeter firewall, outbound connections from the FortiMail, archive `remote-ip` |
| IP | `45.129.0.192` | perimeter firewall, proxy logs |
| SHA-256 | `8953ec7960b09f544a880b072ad4e6cfda7a8303f486251d3478dcfdfbac23b6` | `ld.so.preload` in copies or images of the appliance |
| File | `/data/etc/ld.so.preload` | its mere presence on a FortiMail is already anomalous |
| Account | `archive234` in the archive configuration | configuration backup |
| Log | `Internal user … failed to log in.` | authentication event; only useful correlated with the above |

On the firewall, **the outbound connection from the FortiMail** to the first IP is worth more than
the inbound one. The inbound one tells you someone tried. The outbound one tells you the archiving
was already working.

IPs go stale quickly. They're useful for this week's retrospective hunt, not as a permanent block.

### How these rules are evaded {#evasion}

**Rule 1 doesn't see other exit routes.** If the next attacker takes the mail out with the
trojanised binaries instead of archiving, no account gets created. Nor does it protect against a
change of IP. The rule watches a mechanism, not the actor, which is why it's worth pairing with
monitoring of outbound connections from the FortiMail to new destinations.

**Rule 2 depends on a string.** Renaming `/migadmin` is enough to stop it firing. The baseline-based
version I suggest above doesn't have that problem.

**Rules 3 and 4 depend on the payload.** A different encoding of the NULL byte, the traversal in the
body or double URL encoding leave them behind. They're rules for attempts, not for compromise.

**All four depend on the log getting out.** An attacker with root on the appliance can stop sending
syslog or delete what's local. The absence of events from a FortiMail that normally talks a lot is,
in itself, an alert worth having.

## The mitigation that doesn't fit the product {#mitigacion}

| Option | What it does | Cost | What it leaves out |
|---|---|---|---|
| Upgrade to 8.0.2, 7.6.7 or 7.4.9 | fixes the flaw | maintenance window; on 7.2, a branch change | **doesn't clean up a prior compromise** |
| Disable IBE | removes the surface | external recipients can no longer read encrypted mail | nothing, while it stays off |
| Restrict access to trusted networks | reduces who reaches the portal | IBE stops serving external users | contradicts IBE's purpose |
| Block `POST`s with `../` to `/ibe` on the WAF | cuts off the known pattern | needs a WAF that inspects the body | encoding variants |

The command to disable IBE, according to the advisory:

```text
config system encryption ibe
    set status disable
end
```

The third row is the one that doesn't add up for me. Restricting access to private networks is the
standard advice for an admin panel, and Fortinet includes it. Applied to IBE it amounts to switching
it off, because its users are outside by definition. In practice there are two honest options:
switch IBE off until you patch, or keep it running with a WAF in front knowing what the WAF doesn't
cover.

And one more thing: upgrading shuts the door, but it doesn't throw out whoever's already in. Before
signing off a FortiMail that was exposed before the patch, you need to go through the indicators
above, and in particular review the archive configuration.

## Conclusions {#conclusiones}

1. IBE is published on the internet by design. An unauthenticated flaw in that portal has the
   maximum surface, and the "restrict to trusted networks" mitigation amounts to switching it off.
2. Persistence via `ld.so.preload` is the most eye-catching and the least detectable part: it leaves
   no trace in the appliance's logs.
3. What's detectable is what the attacker does **with** the product: the cron job and, above all,
   the archive account with a remote destination. That rule detects the purpose and survives changes
   to the exploit.
4. None of this works if the FortiMail's logs don't reach the SIEM. That's the first change, before
   any rule.
5. Patching doesn't clean up. An appliance exposed during the window has to be reviewed as possibly
   compromised.

## Limitations {#limitaciones}

This is defensive analysis of public sources, not original research. I don't have access to a
FortiMail and I haven't seen the exploit. The versions, files, IPs and log lines come from Fortinet's
FG-IR-26-175 advisory; the `ld.so.preload` hash comes from Truesec's analysis. I haven't found any
verifiable public PoC, and the repositories advertised as such ask for private contact to hand over
the exploit, a pattern that's best treated as suspicious.

The rules are **built on the published log lines, not validated against real telemetry**. What I
have checked: all four pass `sigma check` (sigma-cli 3.1.0) with no errors or warnings and convert
to a Lucene query, and rules 1, 2 and 3 match the example lines in Fortinet's advisory. Rule 4 has no
published proxy log to test it against. The field names (`type`, `subtype`, `ui`, `msg`) follow the
`key=value` format of FortiMail's syslog, but the exact mapping depends on how each SIEM parses them,
and the FortiMail `logsource` isn't a Sigma standard. They need testing in observation mode before
deployment.

On the patch: as of 2 October the fixed versions weren't published, and the advisory was updated on
5 October with the fix. It's worth confirming on Fortinet's support portal that the version for each
branch is actually available before planning the upgrade.

Reading the archiving as an exfiltration channel is my own inference from a log line. It's the most
direct explanation, but Fortinet doesn't describe it that way.

## References {#referencias}

<ol class="refs">
<li><a href="https://www.fortiguard.com/psirt/FG-IR-26-175">FG-IR-26-175: FortiMail path traversal</a>. Fortinet PSIRT, 1 October 2026, updated 5 October.</li>
<li><a href="https://www.truesec.com/hub/blog/cve-2026-104286-fortimail-path-traversal-vulnerability-actively-exploited">CVE-2026-104286 FortiMail Path Traversal Vulnerability Actively Exploited</a>. Truesec.</li>
<li><a href="https://thehackernews.com/2026/10/critical-fortimail-zero-day-flaw.html">Critical FortiMail zero-day flaw</a>. The Hacker News, October 2026.</li>
<li><a href="https://www.helpnetsecurity.com/2026/10/02/fortinet-fortimail-vulnerability-cve-2026-104286/">Critical FortiMail zero-day exploited in the wild (CVE-2026-104286)</a>. Help Net Security, 2 October 2026.</li>
<li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Known Exploited Vulnerabilities Catalog</a>. CISA.</li>
<li><a href="https://sigmahq.io/">SigmaHQ</a>. Rule format specification.</li>
</ol>
