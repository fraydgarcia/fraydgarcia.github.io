---
redirect_from:
  - /research/que-recibe-realmente-una-pyme-turistica/
layout: research
title: "What an internet-facing small tourism business actually receives"
date: 2026-08-04
lang: en
lead: "A multi-service honeypot posing as a holiday accommodation business in Lanzarote, exposed with no advertising and no indexing. Almost 200 intrusion attempts in under an hour."
description: "Results from seven weeks of capture with a T-Pot honeypot simulating the infrastructure of a small hotel business: the volume, origin and nature of the attacks it received."
stack: "T-Pot · Cowrie · Dionaea · Sentrypeer · H0neytr4p · Tanner · Suricata · Elastic"
author: "Fray García"
image: "/assets/img/og/what-a-small-tourism-business-receives.png"
cover_motif: "honeycomb"
toc:
  - title: "Introduction"
    id: introduccion
  - title: "The set-up"
    id: montaje
  - title: "Results"
    id: resultados
    children:
      - title: "Time to first attack"
        id: primer-ataque
      - title: "Volume per sensor, across three windows"
        id: volumen-por-sensor
      - title: "The sensor I didn't expect"
        id: sip
      - title: "Origin"
        id: origen
  - title: "Reading the data"
    id: lectura
    children:
      - title: "The attack is indiscriminate, and that is why it arrives"
        id: indiscriminado
      - title: "Exposure time is the metric that matters"
        id: tiempo-exposicion
      - title: "What a scanner looks for is the cheap stuff"
        id: lo-barato
  - title: "Conclusions"
    id: conclusiones
  - title: "Limitations"
    id: limitaciones
  - title: "References"
    id: referencias
---

## Introduction {#introduccion}

When you talk about cybersecurity with a small hotel business, the conversation tends to run aground on the same line: *"who would want to attack us?"*. It's a reasonable question. A twenty-bed holiday apartment block holds no intellectual property, isn't listed on the stock exchange and never makes the news.

The usual answer — "everyone is a target" — is true but useless, because you can't measure it. So instead of repeating it, I built something that could answer it with data: a **honeypot** that simulated the typical infrastructure of a holiday accommodation business in Lanzarote. I exposed it to the internet and counted what came in.

This article covers what it recorded. The conclusion, up front, is that the question is the wrong one: **nobody wants to attack them in particular**, and that is precisely why they get attacked.

## The set-up {#montaje}

The platform is [T-Pot](https://github.com/telekom-security/tpotce), a distribution that orchestrates several honeypots in Docker containers, with an Elastic stack behind them to centralise and visualise the events.

It was deployed on an **Oracle Cloud Free Tier** instance, with a decoy domain registered in the name of a fictitious accommodation business so that the surface was consistent: if an attacker resolved the name, they found something that looked like a small hotel.

The active sensors and what each one simulated:

| Honeypot | Surface it simulates |
|---|---|
| `Cowrie` | SSH and Telnet, with a full interactive session |
| `H0neytr4p` | Multi-protocol, several ports |
| `Tanner` | Web application, HTTP/HTTPS vulnerabilities |
| `Ciscoasa` | HTTPS interface of a Cisco firewall |
| `Dionaea` | Malware capture |

Cowrie is the most informative of them all: it doesn't just log the authentication attempt, it **lets the attacker in** to a fake file system and records the whole session — which commands they run, what they download, what they try to do next.

<figure>
  <img src="/assets/img/research/tpot-inicio.png" alt="T-Pot landing page with links to Attack Map, Cyberchef, Elasticvue, Kibana and Spiderfoot">
  <figcaption>The T-Pot 24.04.1 landing page. Each link is a different tool over the same data set; the analysis in this article comes from Kibana.</figcaption>
</figure>

> The system was exposed without any advertising campaign, without sending the URL to anyone and without web indexing. Nobody knew it existed.

## Results {#resultados}

### Time to first attack {#primer-ataque}

In **under 60 minutes** from exposure, the system had logged **almost 200 automated intrusion attempts**.

That figure alone answers the opening question better than any argument. There was no grace period, no phase in which someone "discovered" the server. The internet's attack surface is swept continuously and exhaustively, and a new server lands on the lists within minutes.

In the **first 24 hours**: **417 attacks** logged.

### Volume per sensor, across three windows {#volumen-por-sensor}

It's worth being precise here about something that is easily misread, because I presented it wrongly myself in a first version of this article: **honeypot figures mean nothing unless you say which time window they cover.**

In the **first 48 hours** of exposure, the breakdown by sensor was:

| Honeypot | Events | Service |
|---|---|---|
| `H0neytr4p` | ~16,000 | Multi-protocol |
| `Cowrie` | ~11,000 | SSH / Telnet |
| `Tanner` | ~5,000 | HTTP / HTTPS |
| `Ciscoasa` | ~1,000 | HTTPS (firewall) |
| **Total 48 h** | **~33,000** | |

Two months later, with the system well established on the scanning lists, a single **24-hour** window logged more than those first 48 hours:

<figure>
  <img src="/assets/img/research/tpot-24h.png" alt="T-Pot dashboard in Kibana showing 37,000 attacks in 24 hours spread across Dionaea, Cowrie, Sentrypeer and other sensors">
  <figcaption>Last 24 hours, 19–20 May 2026: 37,000 events. Dionaea (18k) and Cowrie (13k) account for most of them.</figcaption>
</figure>

And when the window is widened to **one week**, the figure and the breakdown change scale:

<figure>
  <img src="/assets/img/research/tpot-semana.png" alt="T-Pot dashboard showing 288,000 attacks in one week, with Dionaea, Cowrie and Sentrypeer as the main sensors">
  <figcaption>14–19 May 2026: 288,000 events in seven days. The most targeted ports are 445 (SMB), 5060 (SIP), 443, 80 and 22.</figcaption>
</figure>

| Honeypot | Events (1 week) | Service |
|---|---|---|
| `Dionaea` | ~89,000 | Malware capture (SMB, port 445) |
| `Cowrie` | ~63,000 | SSH / Telnet |
| `Sentrypeer` | ~59,000 | SIP / VoIP (port 5060) |
| `H0neytr4p` | ~34,000 | Multi-protocol |
| `Tanner` | ~19,000 | HTTP / HTTPS |
| **Total 7 days** | **~288,000** | |

Side by side, the three snapshots say something none of them says on its own:

1. **Volume grows with exposure time.** From 417 attacks on day one to ~37,000 on an ordinary day two months later. A new server doesn't land on every list at once: it lands on a few, and those lists get copied.
2. **The mix changes too.** In the first 48 hours, SSH brute force and multi-protocol probing dominated. At the scale of a week, **malware capture over SMB** and **telephony fraud over SIP** move to the front — two surfaces that didn't even appear in the initial snapshot.

The second conclusion is the one that changes the practical advice most. If you measure 48 hours and decide on that basis, you come away thinking the problem is SSH. It is at the start. After that it's something else.

### The sensor I didn't expect {#sip}

Of the whole deployment, the result I least expected was **Sentrypeer**: 59,000 events in a week simulating a SIP PBX. It's the third sensor by volume, ahead of the web sensor.

<figure>
  <img src="/assets/img/research/tpot-sentrypeer.png" alt="Sentrypeer dashboard: breakdown of SIP methods, user agents, source ASNs and the relationship between source IP and dialled number">
  <figcaption>Sentrypeer dashboard. At the top, the breakdown of SIP methods and declared user agents. Bottom left, the source ASNs; the holder of the AS with the most traffic has been deliberately left out — it's a private individual, and all that is known is that traffic left through their network, not that they attacked anyone.</figcaption>
</figure>

The dashboard data explains clearly what is being sought. The dominant method is `REGISTER` — attempts to register as an extension on the PBX, not calls. The declared user agents imitate real handsets — Linksys SPA942, Polycom SoundPoint, Avaya One-X, Cisco IP Phone 7965 — to pass as legitimate endpoints.

The goal is **telephony fraud**: if you manage to register on someone else's PBX, you route calls to premium-rate numbers and the account holder pays the bill. It's a business that has existed for decades and still works because very few people keep an eye on port 5060.

For a holiday accommodation business this is more relevant than the average finding, because **the PBX is a device almost everyone has and almost nobody considers part of the IT perimeter**. The telephony provider installs it, it keeps its default configuration and nobody touches it again. It doesn't appear in any IT inventory.

### Origin {#origen}

The five countries with the highest volume:

1. United States
2. Netherlands
3. Philippines
4. Argentina
5. Saudi Arabia

This list needs reading carefully. **It doesn't show who is attacking; it shows where the traffic comes from.** The United States and the Netherlands top the list because they concentrate cheap, plentiful hosting infrastructure, not because the attacks originate there. The project explicitly excluded attribution from its scope: the data supports statistical and pattern analysis, not individual profiles.

## Reading the data {#lectura}

### The attack is indiscriminate, and that is why it arrives {#indiscriminado}

The relevant finding isn't the volume, it's the **nature** of it. None of those 288,000 weekly events was aimed at a hotel in Lanzarote. They were aimed at *anything that answered*.

That changes a small business's threat model completely. The question stops being *"do we have anything anyone wants?"* and becomes *"are we below the threshold of what an automated scanner exploits without human intervention?"*. That question is much easier to answer, and much easier to act on.

### Exposure time is the metric that matters {#tiempo-exposicion}

If the first attempt arrives in under an hour, there is no margin for "we'll configure it properly next week". A service is either deployed hardened or deployed compromised; there is no intermediate state that lasts.

This has a concrete practical consequence for an accommodation business: **the moment of greatest risk is not when the system has been running for years, but the day something new is installed.** A new point-of-sale terminal, an IP camera, a router the provider leaves with default credentials "temporarily".

### What a scanner looks for is the cheap stuff {#lo-barato}

The breakdown by sensor says it all: SMB, SSH, SIP and web. Not sophisticated exploits — default credentials, management services exposed when they shouldn't be, open shares and known web vulnerabilities with a public exploit.

That's good news, because it means the measures that cut out most of the malicious traffic are also the cheapest.

## Conclusions {#conclusiones}

For a small accommodation business, four things follow from the data:

1. **Exposure is paid for in minutes, not months.** There is no grace period.
2. **You don't need to be a target to be attacked.** The attack doesn't select; it sweeps.
3. **Most malicious traffic is automated and goes for the easy option.** Key-based authentication instead of passwords, closing management services to the outside and changing default credentials neutralise most of it.
4. **Every new service resets the clock.** The risk is concentrated in deployment, not in operation.

## Limitations {#limitaciones}

Being honest about what this data is **not** is part of the result:

- The capture period was **7 weeks**, short of the 8–12 planned. The data set is smaller than intended and several quantitative objectives were still in progress when the report was closed.
- The per-sensor figures are **dashboard readings over specific windows** — 48 hours, 24 hours and 7 days — not a final consolidated count for the seven weeks. Each table says which window it covers, and they can't be compared with each other as if they were totals.
- The first version of this article presented the 48-hour snapshot as if it were the total for the period. That was wrong and has been corrected. I'm leaving it on record because the correction is part of the data: a honeypot figure without its time window means nothing.
- Memory constraints on the initial instance forced me to **temporarily disable Conpot and Elasticpot**, so the ICS/SCADA and Elasticsearch surfaces are under-represented.
- No attribution was done. Geographic origins are those of the egress IP, not of the actor.

A honeypot measures what reaches a decoy, not exactly what would happen to a real installation with its own legitimate traffic and its own users. It's an indicator of the internet's background pressure, and should be read as such.

## References {#referencias}

<ol class="refs">
<li><a href="https://github.com/telekom-security/tpotce">T-Pot — The All In One Honeypot Platform</a>. Deutsche Telekom Security.</li>
<li><a href="https://github.com/cowrie/cowrie">Cowrie SSH/Telnet Honeypot</a>.</li>
<li><a href="https://attack.mitre.org/">MITRE ATT&amp;CK</a>, the framework used to classify the techniques observed.</li>
<li><a href="https://github.com/fraydgarcia/tfg-honeypot-turismo">Full project report</a> — 37 pages, with the methodology, the deployment and the original data (in Spanish).</li>
</ol>
