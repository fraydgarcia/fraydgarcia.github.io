---
redirect_from:
  - /research/el-ssrf-de-mlflow-y-por-que-cisa-le-dio-14-dias/
layout: research
title: "The MLflow SSRF and why CISA gave it 14 days, not 3"
date: 2026-09-06
lang: en
author: "Fray García"
lead: "CVE-2026-64849 is a 9.3 that doesn't execute code: it reads the metadata endpoint's response and walks off with the instance's credentials. The deadline CISA set for it — 14 days, not 3 — describes it better than the press release."
description: "Analysis of CVE-2026-64849: the SSRF chain in MLflow's webhooks, why the target is 169.254.169.254, and why the KEV catalogue assigned it a 14-day deadline under BOD 26-04 rather than the worst tier's 3."
stack: "MLflow · CWE-918 · IMDSv2 · CISA KEV · BOD 26-04 · curl · jq"
toc:
  - title: "Introduction"
    id: introduccion
  - title: "The chain"
    id: anatomia
    children:
      - title: "The unauthenticated endpoint"
        id: el-endpoint
      - title: "The validation bypass"
        id: el-bypass
      - title: "The target: 169.254.169.254"
        id: el-objetivo
  - title: "Why the metadata endpoint is the prize"
    id: por-que-imds
  - title: "The 9.3 and the deadline"
    id: el-numero-y-el-plazo
    children:
      - title: "The vector, field by field"
        id: el-vector
      - title: "Fourteen days, not three"
        id: el-plazo
      - title: "How to pull it yourself"
        id: reproducir
  - title: "What can be detected"
    id: deteccion
  - title: "What can be done"
    id: mitigacion
  - title: "Conclusions"
    id: conclusiones
  - title: "Limitations"
    id: limitaciones
  - title: "References"
    id: referencias
image: "/assets/img/og/mlflow-ssrf-and-why-cisa-gave-it-14-days.png"
cover_motif: "hook"
---

## Introduction {#introduccion}

On 17 August 2026 **CVE-2026-64849** was assigned: an SSRF flaw in the MLflow
server with a CVSS score of 9.3. The first telemetry tools logged indiscriminate
scanning for exposed instances **within hours** of the assignment. On 19 August
CISA added it to its catalogue of exploited vulnerabilities.

None of that is unusual for a 9.3 in a product people publish without
authentication. What made me stop was the deadline: CISA set it for
**2 September**. Fourteen days. In [the analysis of the KEV
catalogue]({{ '/research/cisa-deadline-from-21-days-to-3/' | relative_url }}) we saw
that since June 2026 the new directive's worst tier is **three days**, and that it
covers things reachable from the internet, automatable and with total impact. This
CVE comfortably meets the first three requirements. Why 14 and not 3?

The short answer, up front for anyone who won't read on: because
**CVE-2026-64849 steals credentials, it doesn't take control of the system**. It's
a confidentiality flaw, and the directive's decision tree treats it as what it is.
And there's a second uncomfortable detail: the control that neutralises this
entire class of attack — IMDSv2 — has been available on AWS since 2019 and is still
optional.

## The chain {#anatomia}

MLflow is a platform for managing machine learning experiments and models. The
relevant component here is the **model registry** and, within it, the
**webhooks**: HTTP notifications MLflow sends to a URL when something happens (a
new model, a stage change). Like any webhook system, it comes with a "test" button
that fires a test request at the configured URL.

### The unauthenticated endpoint {#el-endpoint}

The MLflow server (`mlflow server`) **has no authentication in its default
configuration**. The entire REST API is open to anyone who can reach the port.
Among those endpoints is the webhook test one:

```
POST /api/2.0/mlflow/webhooks/{id}/test
```

An attacker without credentials can register a webhook and ask for it to be
tested. The test request is made by **the server**, not the client. That's the
first ingredient of any SSRF: a trusted machine making network requests on your
behalf.

### The validation bypass {#el-bypass}

MLflow wasn't ignoring the problem. Version 3.10.0 added a function,
`_validate_webhook_url`, precisely to stop webhooks from pointing at internal
destinations. The flaw is in how it validates:

- It checks the URL's **host name**, not the **IP address** it resolves to.
- The HTTP session that sends the request **follows redirects** (a `302`) without
  re-validating the destination.
- The `/test` endpoint **returns the response body** to the caller.

With those three pieces, the chain is straightforward. The attacker registers a
webhook pointing at a domain they own over HTTPS — it passes validation — and that
domain responds with a `302` redirecting to `http://169.254.169.254/...`. MLflow
follows the redirect, receives the internal service's response and **reflects it
back**. It's a full-read SSRF, not a blind one.

There's a second route via **DNS rebinding**: since the IP is resolved once when
validating and again when connecting, there's a window in which the same name can
point first to a public IP and then to an internal one. The result is the same.

### The target: 169.254.169.254 {#el-objetivo}

<figure>
<svg viewBox="0 0 900 300" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Chain diagram: the attacker calls the webhook test endpoint; the MLflow server follows a redirect to the metadata endpoint at 169.254.169.254 and returns the instance's credentials to the attacker">
  <defs>
    <marker id="ar" viewBox="0 0 10 10" refX="9" refY="5" markerWidth="7" markerHeight="7" orient="auto-start-reverse">
      <path d="M0,0 L10,5 L0,10 z" fill="#5E5D59"/>
    </marker>
  </defs>
  <g font-family="'Instrument Sans', sans-serif" font-size="12" fill="#141413">
    <rect x="20" y="112" width="150" height="56" rx="3" fill="none" stroke="#C9C6BA"/>
    <text x="95" y="136" text-anchor="middle">Attacker</text>
    <text x="95" y="153" text-anchor="middle" font-size="10" fill="#5E5D59">no credentials</text>

    <rect x="330" y="112" width="170" height="56" rx="3" fill="none" stroke="#B5532F" stroke-width="1.5"/>
    <text x="415" y="136" text-anchor="middle">MLflow server</text>
    <text x="415" y="153" text-anchor="middle" font-size="10" fill="#5E5D59">instance role attached</text>

    <rect x="690" y="112" width="190" height="56" rx="3" fill="none" stroke="#C9C6BA"/>
    <text x="785" y="132" text-anchor="middle">169.254.169.254</text>
    <text x="785" y="149" text-anchor="middle" font-size="10" fill="#5E5D59">metadata endpoint</text>
  </g>
  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#3D3D3A">
    <line x1="170" y1="130" x2="326" y2="130" stroke="#5E5D59" marker-end="url(#ar)"/>
    <text x="248" y="122" text-anchor="middle">1 · POST /webhooks/{id}/test</text>

    <line x1="500" y1="130" x2="686" y2="130" stroke="#5E5D59" marker-end="url(#ar)"/>
    <text x="593" y="122" text-anchor="middle">2 · follows the 302</text>

    <line x1="686" y1="150" x2="500" y2="150" stroke="#5E5D59" marker-end="url(#ar)"/>
    <text x="593" y="166" text-anchor="middle">3 · STS credentials</text>

    <line x1="326" y1="150" x2="170" y2="150" stroke="#5E5D59" marker-end="url(#ar)"/>
    <text x="248" y="166" text-anchor="middle">4 · body reflected</text>
  </g>
  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">
    <text x="20" y="210">CVE-2026-64849 · CWE-918 · FULL-READ SSRF · UNAUTHENTICATED</text>
  </g>
</svg>
<figcaption>The test request is issued by the MLflow server, which holds the instance role. The <code>/test</code> endpoint returns the body, so the credentials from step 3 reach the attacker in step 4.</figcaption>
</figure>

The SSRF on its own lets you read internal services: an unexposed dashboard, a
database with an HTTP API, another microservice. Annoying, but contained. What
turns this flaw into a 9.3 is that on a cloud instance there's an internal
destination that is almost always there and almost always pays off: the **metadata
endpoint**.

## Why the metadata endpoint is the prize {#por-que-imds}

Every AWS EC2 instance can query `http://169.254.169.254/` to learn things about
itself. If the instance has an **IAM role attached**, that endpoint also hands out
**temporary credentials** (`AccessKeyId`, `SecretAccessKey`, `Token`) with the
role's permissions. GCP and Azure have their equivalent
(`metadata.google.internal`, Azure's IMDS) built on the same idea.

That design is convenient: the application doesn't store keys, it asks for them
when it needs them and they rotate on their own. The problem is that **anything
that can make an HTTP request from the instance can ask for them too** — and an
SSRF is exactly that.

AWS released **IMDSv2** in 2019 to close this route. It changes the protocol for
accessing metadata:

| | IMDSv1 | IMDSv2 |
|---|---|---|
| Getting credentials | one `GET` | first a `PUT` to request a token, then the `GET` with the `X-aws-ec2-metadata-token` header |
| Network hops | unlimited | `HttpPutResponseHopLimit` (1 by default on new instances) |
| SSRF resistance | none | high |

Most SSRFs only allow `GET` and don't let you set arbitrary headers. Against
IMDSv2 that isn't enough: without the preceding `PUT` and without the token header,
the request is rejected. **IMDSv2 doesn't fix the MLflow SSRF, but it stops it
reaching the credentials.**

The nuance that keeps it alive in 2026: IMDSv2 is still **opt-in**. If
`HttpTokens` isn't set to `required`, IMDSv1 keeps answering, and many older
instances have it enabled for compatibility.

## The 9.3 and the deadline {#el-numero-y-el-plazo}

### The vector, field by field {#el-vector}

The published CVSS 3.1 vector is:

```
AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:L/A:N
```

| Field | Value | Reading |
|---|---|---|
| AV — attack vector | N (network) | reachable over the network |
| AC — complexity | L (low) | no race to win or unusual conditions needed |
| PR — privileges | N (none) | unauthenticated |
| UI — interaction | N (none) | nobody has to click |
| S — scope | C (changed) | jumps from MLflow to another system (the metadata endpoint) |
| **C — confidentiality** | **H (high)** | reads credentials |
| **I — integrity** | **L (low)** | barely modifies anything |
| **A — availability** | **N (none)** | doesn't take the service down |

The 9.3 comes from the first four fields plus the scope change. But look at the
last three: **the impact is read-only**. As we saw in [the analysis of
CVE-2026-56164]({{ '/research/cve-2026-56164-a-5-3-that-is-also-a-9-8/' | relative_url }}),
a round number is a poor summary of a flaw. Here the 9.3 says "critical" and it's
right; what it doesn't say is that "critical" here means *they steal your keys*,
not *they execute code on you*.

### Fourteen days, not three {#el-plazo}

CISA doesn't use CVSS scores to set deadlines. Since **BOD 26-04** it uses a
decision tree with four signals: public exposure, presence in KEV, automation and
technical impact. The combination produces widely spaced tiers, from "the next
maintenance window" down to **three days** for the worst case.

CVE-2026-64849 ticks three of the four boxes without argument: it's **reachable
from the internet** (that's why it's being scanned), it's **in KEV** and it's
**automatable** (one request, no session, drops straight into a scanner). The
fourth is where it falls short. The three-day tier requires **total technical
impact** — control of the system — and this is credential disclosure: **partial**
impact. That's why it lands in the 14-day tier.

And the actual deadline confirms it. The catalogue entry:

| Field | Value |
|---|---|
| `dateAdded` | 2026-08-19 |
| `dueDate` | 2026-09-02 |
| Difference | **14 days** |

It's not that CISA was taking it easy. It's that the framework, applied to this
flaw, gives 14. The deadline is consistent with what the flaw does, neither harsh
nor soft — exactly the behaviour we expected from the directive.

### How to pull it yourself {#reproducir}

The catalogue is a public JSON file. This CVE's entry comes out in one line:

```bash
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
| jq '.vulnerabilities[] | select(.cveID=="CVE-2026-64849")
      | {added: .dateAdded, due: .dueDate,
         producto: .product, accion: .requiredAction}'
```

And the deadline in days, with the same pattern as the KEV article:

```python
import datetime
added = datetime.date(2026, 8, 19)
due   = datetime.date(2026, 9, 2)
print((due - added).days)   # 14
```

Everything below about the decision tree is my own interpretation of public data;
the deadline, on the other hand, is a figure you can recalculate right now.

## What can be detected {#deteccion}

Assuming you already have an exposed MLflow instance and want to know whether it's
been touched, in order of reliability:

1. **Outbound connection from the instance to `169.254.169.254`.** From a web
   application's process this should almost never happen: what talks to the
   metadata endpoint is the AWS SDK, not the web server handling a request. A hit
   on the endpoint **right after** an inbound `POST` to
   `/api/2.0/mlflow/webhooks/{id}/test` is the cleanest signal. You need netflow
   or host connection logging.
2. **Webhook creation and calls to `/test` from an unauthenticated or external
   source**, in the reverse proxy's access log or in MLflow's own log.
3. **The spike in untargeted scanning after 17 August.** If you keep logs from that
   week, the pattern of requests to webhook API paths from many different IPs is
   visible after the fact.

The honest caveat, in line with [the rules in the passkeys
article]({{ '/research/synced-passkeys-do-not-live-in-the-tpm/' | relative_url }}):
MLflow **logs very little** by default. Without a reverse proxy in front keeping
the access log, or without instrumenting the host, you'll probably only be left
with the netflow from step 1. These ideas are reasoned from the mechanics of the
flaw, not validated against real telemetry from an attack.

## What can be done {#mitigacion}

In order from what covers the most to what covers the least:

1. **Don't expose MLflow to the internet.** It has no authentication by default.
   Behind a VPN or an authenticating proxy, with no public face, this CVE stops
   mattering.
2. **`HttpTokens=required` on every instance**, with `HttpEndpoint=enabled` and
   `HttpPutResponseHopLimit=1`. This neutralises the **entire class**: the next
   SSRF in the next tool won't reach the credentials either.
3. **Egress filtering** to `169.254.169.254` and the link-local range from
   workloads that don't need to talk to the metadata service.
4. **Upgrade to MLflow 3.15.0** (the fix landed in PR #24258). This closes *this*
   flaw. It doesn't close the next one.

The order isn't accidental. Upgrading is what everyone asks for first and what
protects least in the medium term: it patches a symptom. Points 1 and 2 are
architectural and hold for the CVE that hasn't been published yet.

## Conclusions {#conclusiones}

1. **CVE-2026-64849 is a confidentiality flaw.** The 9.3 is correct, but the real
   impact is theft of temporary credentials, not code execution. The vector says
   so: `C:H / I:L / A:N`.
2. **The 14-day deadline is consistent, not soft.** BOD 26-04's three-day tier
   requires total impact; credential disclosure is partial. The framework, applied
   properly, gives 14.
3. **Urgency is set by "exposed and automatable".** It was being scanned within
   hours, before it entered KEV — the same pattern you see from a honeypot. That
   doesn't depend on the score.
4. **The control that matters is old.** IMDSv2 has been closing this route since
   2019 and is still optional. Every SSRF that reaches the credentials does so on
   an instance with IMDSv1 still enabled.
5. **Upgrading is the last item on the useful list, not the first.** It closes this
   CVE; it doesn't close the class.

## Limitations {#limitaciones}

- **This is an analysis of public sources**: the security advisory
  (GHSA-7gwp-5pfp-969j), the KEV entry and third-party reports. I haven't
  reproduced the attack or launched it against any target, and this article
  doesn't contain an actionable chain for doing so.
- **The reading of the BOD 26-04 decision tree is my own interpretation.** CISA
  doesn't publish which combination of signals it applied to each catalogue entry;
  I infer the 14-day tier from the actual deadline and the definition of the tiers.
- **The deadline is a snapshot.** `dateAdded` and `dueDate` are from the catalogue
  as it stood in early September 2026; KEV entries can be revised.
- **"MLflow has no auth by default" and "many instances use IMDSv1" are statements
  about the usual state of the product and of the EC2 estate**, not my own
  measurement of a specific set of systems.

## References {#referencias}

<ol class="refs">
<li><a href="https://github.com/advisories/GHSA-7gwp-5pfp-969j">Unauthenticated full-read SSRF in webhook delivery (CVE-2026-64849)</a>. GitHub Advisory Database, with the CVSS vector, the affected versions and the bypass mechanism.</li>
<li><a href="https://www.cisa.gov/news-events/alerts/2026/08/19/cisa-adds-one-known-exploited-vulnerability-catalog">CISA Adds One Known Exploited Vulnerability to Catalog</a>. CISA, 19 August 2026.</li>
<li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Known Exploited Vulnerabilities Catalog</a>. CISA. Entry for CVE-2026-64849: <code>dateAdded</code> 2026-08-19, <code>dueDate</code> 2026-09-02.</li>
<li><a href="https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk">BOD 26-04 — Prioritizing Security Updates Based on Risk</a> and its <a href="https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk">implementation guidance</a>. CISA, with the table of deadline tiers.</li>
<li><a href="https://github.com/mlflow/mlflow/pull/24258">Fix DNS-rebinding SSRF bypass in webhook delivery</a>. mlflow/mlflow PR #24258, included in version 3.15.0.</li>
<li><a href="https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/configuring-instance-metadata-service.html">Use IMDSv2</a>. AWS EC2 User Guide, on <code>HttpTokens</code>, the token header and <code>HttpPutResponseHopLimit</code>.</li>
<li><a href="https://thehackernews.com/2026/08/attackers-exploit-mlflow-ssrf-flaw-to.html">Attackers Exploit MLflow SSRF Flaw to Steal Cloud Credentials and Secrets</a>. The Hacker News, with the scanning timeline from watchTowr and VulnCheck.</li>
<li><a href="https://www.securityweek.com/mlflow-vulnerability-exploited-for-cloud-credential-theft/">MLflow Vulnerability Exploited for Cloud Credential Theft</a>. SecurityWeek.</li>
</ol>
