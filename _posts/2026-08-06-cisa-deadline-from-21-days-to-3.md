---
redirect_from:
  - /research/el-plazo-de-cisa-paso-de-21-dias-a-3/
layout: research
title: "CISA's deadline went from 21 days to 3"
date: 2026-08-06
lang: en
author: "Fray García"
image: "/assets/img/og/cisa-deadline-from-21-days-to-3.png"
cover_motif: "hourglass"
lead: "For three years, almost everything added to the KEV catalogue came with 21 days to patch. In 2026 that number has collapsed to 3. The entire catalogue — 1,660 entries — shows it month by month."
description: "Analysis of CISA's full Known Exploited Vulnerabilities catalogue: how the remediation deadline went from a stable 21-day standard to a median of 3 in 2026, what changed with BOD 26-04 and what it means for a small team."
stack: "CISA KEV · BOD 26-04 · SSVC · Python · curl"
toc:
  - title: "Introduction"
    id: introduccion
  - title: "The data"
    id: el-dato
    children:
      - title: "How to pull it yourself"
        id: reproducir
  - title: "The series: three years stuck at 21"
    id: serie
  - title: "What changed: BOD 26-04"
    id: bod
  - title: "Why three days and not twenty-one"
    id: por-que
  - title: "What it means if you're not a federal agency"
    id: que-significa
  - title: "What a small team can do"
    id: que-hacer
  - title: "Conclusions"
    id: conclusiones
  - title: "Limitations"
    id: limitaciones
  - title: "References"
    id: referencias
---

## Introduction {#introduccion}

While writing [the analysis of CVE-2026-56164]({{ '/research/cve-2026-56164-a-5-3-that-is-also-a-9-8/' | relative_url }}) a detail caught my eye that I noted down without developing: CISA added that vulnerability to its catalogue of exploited flaws on 14 July and set the deadline for the 17th. **Three days.**

It struck me as odd, because the number I had in my head for the KEV catalogue was 21 days. So instead of trusting my memory, I downloaded the whole catalogue and counted.

The result is that my memory was right and the catalogue has changed. **The 21-day deadline was the de facto standard for three years and in 2026 it has broken.** Since June, the median is three days.

This article is that count: what the full catalogue says, what changed for the deadline to change and what the consequences are for anyone running systems without a team behind them.

## The data {#el-dato}

CISA's **Known Exploited Vulnerabilities** catalogue is the public list of vulnerabilities with confirmed real-world exploitation. Each entry carries, among other fields, `dateAdded` and `dueDate`: when it was added and by when it must have been remediated. The difference between the two is the deadline.

On version **2026.08.04** of the catalogue — **1,660 entries**, going back to 3 November 2021 — the median deadline by year:

| Year | Entries | Median | Most frequent deadline |
|---|---|---|---|
| 2021 | 311 | 181 days | 181 days (61 %) |
| 2022 | 555 | 21 days | 21 days (73 %) |
| 2023 | 187 | 21 days | 21 days (**95 %**) |
| 2024 | 186 | 21 days | 21 days (**94 %**) |
| 2025 | 245 | 21 days | 21 days (**92 %**) |
| 2026 | 176 | 14 days | **3 days** (39 %) |

The 181 days in 2021 are the catalogue's launch: the older vulnerabilities added on day one were given six months. From 2022 the system settles at 21 days and stays there. Between 2023 and 2025, **more than nine in ten entries come with exactly 21 days**.

And in 2026 it breaks. Month by month:

<figure>
<svg viewBox="0 0 900 380" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Chart: the median remediation deadline in the KEV catalogue holds at 21 days from 2022 to February 2026, drops to 14 in March and to 3 in June">
  <g font-family="'JetBrains Mono', monospace" font-size="11" fill="#5E5D59">
    <text x="72" y="75" text-anchor="end">21</text>
    <text x="72" y="148" text-anchor="end">14</text>
    <text x="72" y="221" text-anchor="end">7</text>
    <text x="72" y="294" text-anchor="end">0</text>
  </g>
  <g stroke="#F0EEE6" stroke-width="1">
    <line x1="84" y1="71" x2="870" y2="71"/>
    <line x1="84" y1="144" x2="870" y2="144"/>
    <line x1="84" y1="217" x2="870" y2="217"/>
  </g>
  <line x1="84" y1="290" x2="870" y2="290" stroke="#C9C6BA" stroke-width="1"/>

  <path d="M120,71 H480 V144 H676 V259 H840" fill="none" stroke="#B5532F" stroke-width="2.5"/>
  <g fill="#141413">
    <circle cx="120" cy="71" r="3.5"/><circle cx="186" cy="71" r="3.5"/>
    <circle cx="251" cy="71" r="3.5"/><circle cx="316" cy="71" r="3.5"/>
    <circle cx="382" cy="71" r="3.5"/><circle cx="447" cy="71" r="3.5"/>
    <circle cx="513" cy="144" r="3.5"/><circle cx="578" cy="144" r="3.5"/>
    <circle cx="644" cy="144" r="3.5"/>
    <circle cx="709" cy="259" r="3.5"/><circle cx="775" cy="259" r="3.5"/>
    <circle cx="840" cy="259" r="3.5"/>
  </g>

  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59" text-anchor="middle">
    <text x="120" y="311">2022</text><text x="186" y="311">2023</text>
    <text x="251" y="311">2024</text><text x="316" y="311">2025</text>
    <text x="382" y="311">JAN</text><text x="447" y="311">FEB</text>
    <text x="513" y="311">MAR</text><text x="578" y="311">APR</text>
    <text x="644" y="311">MAY</text><text x="709" y="311">JUN</text>
    <text x="775" y="311">JUL</text><text x="840" y="311">AUG</text>
  </g>
  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59" text-anchor="middle">
    <text x="251" y="330">ANNUAL MEDIAN</text>
    <text x="611" y="330">2026, MONTH BY MONTH</text>
  </g>
  <line x1="349" y1="40" x2="349" y2="296" stroke="#DEDCD1" stroke-width="1" stroke-dasharray="3 4"/>

  <g font-family="'Instrument Sans', sans-serif" font-size="12">
    <text x="130" y="58" fill="#3D3D3A">21 days — the standard for four years</text>
    <text x="709" y="284" fill="#141413" font-weight="600">3 days</text>
    <text x="513" y="132" fill="#3D3D3A">14</text>
  </g>
  <g font-family="'JetBrains Mono', monospace" font-size="10" fill="#5E5D59">
    <text x="84" y="360">MEDIAN REMEDIATION DEADLINE · KEV CATALOGUE 2026.08.04 · N=1,660</text>
  </g>
</svg>
<figcaption>Median deadline between <code>dateAdded</code> and <code>dueDate</code>. The first four points are annual medians; the next eight are 2026 monthly medians. Calculated over the full catalogue.</figcaption>
</figure>

| 2026 month | Entries | Median | Shortest deadline |
|---|---|---|---|
| January | 17 | 21 days | 3 |
| February | 28 | 21 days | 2 |
| March | 26 | 14 days | 3 |
| April | 31 | 14 days | 3 |
| May | 21 | 14 days | 3 |
| June | 23 | **3 days** | 3 |
| July | 26 | **3 days** | 3 |
| August (partial) | 4 | **3 days** | 3 |

Of the 176 entries in 2026, **71 come with three days or fewer**. The first with a three-day deadline is from 27 January: `CVE-2026-24858`, from Fortinet.

### How to pull it yourself {#reproducir}

None of this needs privileged access or paid tools. The catalogue is a public JSON file:

```bash
curl -s https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json \
  -o kev.json
```

And the calculation fits in a few lines:

```python
import json, datetime, statistics, collections

kev = json.load(open("kev.json"))["vulnerabilities"]
plazo = lambda v: (datetime.date.fromisoformat(v["dueDate"])
                   - datetime.date.fromisoformat(v["dateAdded"])).days

por_mes = collections.defaultdict(list)
for v in kev:
    por_mes[v["dateAdded"][:7]].append(plazo(v))

for mes in sorted(por_mes):
    print(mes, len(por_mes[mes]), statistics.median(por_mes[mes]))
```

I mention it because it matters more than it seems: **this article contains no figure you can't recalculate in two minutes.** If anything below looks doubtful to you, check it.

## The series: three years stuck at 21 {#serie}

It's worth pausing on how stable this was before 2026. In 2023, out of 187 entries, **177 came with exactly 21 days**. In 2024, 175 out of 186. In 2025, 226 out of 245.

That's not a trend: it's a rule. The deadline didn't depend on the vulnerability. It made no difference whether it was unauthenticated remote code execution on a perimeter device or a local privilege escalation that requires you to be inside already: 21 days for both.

And it made sense. A fixed deadline is easy to audit, easy to plan for and doesn't force anyone to argue each case. The cost is that it treats unequal things equally.

## What changed: BOD 26-04 {#bod}

In 2026 CISA issued directive **BOD 26-04, *Prioritizing Security Updates Based on Risk***, which **revokes and supersedes BOD 22-01** — the one that created the KEV catalogue and the fixed deadline — as well as BOD 19-02. It binds US Federal Civilian Executive Branch agencies and FedRAMP cloud providers.

The underlying change is that the deadline stops being a constant and instead comes from a combination of risk signals:

| Signal | What it asks |
|---|---|
| Public exposure | Is it reachable from the internet? |
| Presence in KEV | Is there confirmed exploitation? |
| Automatable | Can it be launched at scale without human intervention? |
| Technical impact | Partial or total control of the system? |

The combination produces widely spaced tiers: from **fix it in the system's next update**, for anything neither exposed nor exploited, down to **three days** for the worst case. And that worst case — exposed, in KEV, automatable and with total control — isn't closed by patching: the directive also requires **forensic triage**, i.e. checking whether the system was already compromised *before* the patch was applied.

It's the same decision framework we already saw at work in the SharePoint case: not a 0-to-10 score, but a tree of questions. What showed up there in a single CVE shows up here across the whole series.

## Why three days and not twenty-one {#por-que}

The easy reading would be "CISA has got tough". I think it's the other way round, and the data backs it up: the directive **relaxes** the deadlines for almost everything and tightens them only where needed.

Look at the minimum column in the monthly table: as early as January and February 2026, with a median of 21, there were entries with deadlines of 2 and 3 days. The tier didn't appear out of nowhere in June; what happened in June is that **the profile of what enters the catalogue filled up with worst-tier cases**.

And that's where it gets interesting, because the reason the deadline shrinks is the same one I measured in the honeypot: **automated exploitation doesn't wait**. If a flaw is reachable from the internet, needs no credentials and can be dropped into a scanner, the time between its publication and someone trying it against the entire address range isn't measured in weeks. A 21-day deadline for something like that protects against nothing; it just documents after the fact.

A nuance worth not missing: the share of entries with known use in ransomware campaigns **hasn't gone up** — 23 % in 2024, 11 % in 2025, 12 % so far in 2026. The tightening isn't a response to more ransomware, but to a different way of classifying urgency.

## What it means if you're not a federal agency {#que-significa}

Formally, nothing: BOD 26-04 binds US federal agencies, not a small business in Lanzarote or a Spanish company.

In practice, quite a lot, for two reasons.

The first is that **the KEV catalogue has become the informal "this one really matters" standard** for half the industry. Insurers, compliance frameworks, vulnerability management tools and procurement tenders reference it. When the issuer of that list decides certain cases need three days, that number ends up seeping into maintenance contracts everywhere.

The second is more direct: **the deadline isn't set by CISA, it's set by the attacker.** CISA is just measuring it better. Your server doesn't have 21 days because a directive said so; it has however long it takes someone to include it in a sweep.

The operational consequence is uncomfortable: if the worst case demands three days, **the maintenance window has to exist before the CVE does**. You can't negotiate an emergency outage with management within 72 hours unless there's a prior procedure that allows it. Preparation is the control, not the reaction.

## What a small team can do {#que-hacer}

Without dedicated staff, the margin is narrow but not zero:

1. **Know what you have exposed.** The first filter in the decision tree is public exposure, and it's also the only one you can change cheaply yourself. An inventory of what answers from the internet is worth more than any intelligence subscription.
2. **Subscribe to KEV, not to "every CVE".** It's around 180 entries a year, not 40,000. That's an amount one person can review.
3. **Have the maintenance window agreed in advance**, with the notification and rollback procedure written down. Three days isn't enough to invent a process.
4. **Separate patching from checking.** The most ignored part of BOD 26-04 is forensic triage: if something had been exposed and exploitable for days, patching and moving on doesn't answer the question of whether they already got in. Indicators of compromise survive the patch — [with SharePoint that's very clear]({{ '/research/cve-2026-56164-a-5-3-that-is-also-a-9-8/#cadena' | relative_url }}).
5. **Accept that not everything is urgent.** This is the other side, and the most useful one: the directive explicitly allows low-risk items to be deferred. A small team that tries to patch everything with the same urgency arrives late to what matters.

## Conclusions {#conclusiones}

1. **The 21-day standard existed and is over.** Three years with more than 90 % of entries on exactly that deadline, and a median of 3 days since June 2026.
2. **The change isn't one of intensity, it's one of method.** It moves from a fixed deadline for everything to a deadline derived from exposure, confirmed exploitation, automation and impact.
3. **Urgency is no longer set by severity.** It's set by the flaw being reachable and automatable — exactly what you observe from a honeypot.
4. **Three days isn't a patching target, it's a preparedness target.** You meet it with the maintenance window and the procedure already in place, or you don't meet it.
5. **Patching doesn't tell you whether they already got in.** The most urgent tier requires forensic triage, and that part has no shortcut.

## Limitations {#limitaciones}

- **KEV only contains what is exploited *and known*.** It isn't the universe of what gets exploited; it's the subset CISA has confirmed and decided to publish. Changes in the catalogue may reflect changes in publication criteria as much as changes in reality.
- **I measure deadlines, not compliance.** The catalogue says by when something had to be fixed, not whether anyone fixed it. I have no data at all on real compliance rates.
- **Correlation, not proven causation.** I attribute the step change to BOD 26-04 because it coincides in time and because the directive describes exactly those tiers, but I haven't verified entry by entry which combination of the tree was applied to each one.
- **August 2026 is four entries.** The median of a month with `n=4` doesn't support any trend on its own; it's in the table for completeness.
- **The obligation applies only to US FCEB agencies.** Everything I say about its effect outside that scope is my own interpretation, not a requirement.
- **It's a snapshot as of 4 August 2026.** The catalogue changes every week; the calculation is reproducible, the result may not be in a few months' time.

## References {#referencias}

<ol class="refs">
<li><a href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog">Known Exploited Vulnerabilities Catalog</a>. CISA. Version 2026.08.04, 1,660 entries, downloaded on 5 August 2026.</li>
<li><a href="https://www.cisa.gov/news-events/directives/bod-26-04-prioritizing-security-updates-based-risk">BOD 26-04 — Prioritizing Security Updates Based on Risk</a>. CISA.</li>
<li><a href="https://www.cisa.gov/news-events/directives/bod-26-04-implementation-guidance-prioritizing-security-updates-based-risk">BOD 26-04 — Implementation Guidance</a>. CISA, with the tier table and the forensic triage requirement.</li>
<li><a href="https://www.cisa.gov/news-events/directives/binding-operational-directive-22-01">BOD 22-01</a>. CISA, the revoked directive that created the catalogue and the fixed deadline.</li>
<li><a href="https://www.cisa.gov/stakeholder-specific-vulnerability-categorization-ssvc">SSVC — Stakeholder-Specific Vulnerability Categorization</a>. CISA, the decision tree behind the tiers.</li>
<li><a href="https://nucleussec.com/blog/navigating-requirements-cisa-bod-26-04/">Navigating the requirements of CISA BOD 26-04</a>. Nucleus Security, breakdown of the deadline tiers.</li>
</ol>
