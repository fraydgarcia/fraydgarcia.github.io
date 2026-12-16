---
layout: research
title: "Agenta: the read-only role that runs code"
date: 2026-12-16
lang: en
author: "Fray García"
image: "/assets/img/og/agenta-the-read-only-role-that-runs-code.png"
cover_motif: "terminal"
lead: "In Agenta's default self-hosted setup, the built-in Editor role — described as content-level, below Developer and Admin — can run arbitrary Python on the services container through a custom-code evaluator. The runner it reaches is a bare exec() with no sandbox. The vulnerability isn't only the missing sandbox: it's that a role an inviting Owner reads as 'can edit prompts' is, in practice, shell access to the host. Tracked as GHSA-m9g3-hhhh-g2q6, fixed in 0.133.2."
description: "Coordinated-disclosure write-up of an RBAC-to-RCE gap in self-hosted Agenta (GHSA-m9g3-hhhh-g2q6): how the Editor role reaches a no-sandbox exec() runner, a fix that was shipped and then reverted, and how to detect the attack in application and container telemetry."
stack: "Agenta · LLMOps · RBAC · RestrictedPython · Daytona · Docker · Sigma · Falco"
toc:
  - title: "Introduction"
    id: introduccion
  - title: "The role that shouldn't"
    id: rol
    children:
      - title: "What Editor is sold as"
        id: editor
      - title: "What Editor can actually reach"
        id: alcance
  - title: "From evaluator to exec()"
    id: exec
  - title: "The fix that was reverted"
    id: revert
  - title: "Reproduction"
    id: repro
    children:
      - title: "The negative control"
        id: control
      - title: "Code execution, confirmed from outside the request"
        id: verificacion
  - title: "Impact"
    id: impacto
  - title: "Detection"
    id: deteccion
    children:
      - title: "The config smell is in your own logs"
        id: smell
      - title: "The unexpected child in the services container"
        id: proceso
      - title: "The evaluator a non-admin created"
        id: evaluador
  - title: "If you self-host Agenta"
    id: mitigacion
  - title: "Conclusions"
    id: conclusiones
  - title: "Limitations"
    id: limitaciones
  - title: "References"
    id: referencias
---

## Introduction {#introduccion}

Agenta is an open-source LLMOps platform: you host it, invite your team, and they build
prompts, test sets and evaluators. Like most products with teammates, it has roles. The
one in the middle, **Editor**, is sold as content-level — "can edit prompts, testsets,
evaluators, and workflows" — sitting explicitly below Developer, Admin and Owner, with no
infrastructure permission attached.

In the default, zero-configuration self-hosted setup, that Editor role can run arbitrary
Python on the `services` container, as that container's own user, with access to the
platform's secrets. No admin credential, no container access, no misconfiguration on the
operator's part — just the shipped defaults and a role you'd hand a teammate without a
second thought.

I reported this to Agenta through their coordinated-disclosure process. It is fixed in
**0.133.2** and tracked as **[GHSA-m9g3-hhhh-g2q6](https://github.com/Agenta-AI/agenta/security/advisories/GHSA-m9g3-hhhh-g2q6)**.
This write-up is the defensive version: not just how the attack works, but what it leaves
behind, because the most useful finding here isn't the `exec()` — it's that a role an Owner
reads as "can edit content" is, in practice, shell access to the host.

## The role that shouldn't {#rol}

### What Editor is sold as {#editor}

The whole class of bug here is a **permission-perception gap**. The missing sandbox is the
mechanism; the vulnerability is that nothing in the product tells the person doing the
inviting that "Editor" and "can run code on my server" are the same sentence.

Role hierarchies train operators to reason by altitude: Owner > Admin > Developer > Editor >
Annotator > Viewer. You grant Editor to someone you trust with *content*, the same way you'd
give a writer access to a CMS. The word does the talking, and the word says "edit."

### What Editor can actually reach {#alcance}

Under the hood, creating and running a custom-code evaluator requires `EDIT_EVALUATORS` plus
the permission to trigger an evaluation run. Both are granted to **Editor**. Triggering an
*already-created* evaluator is reachable even by the lower **Annotator** role, which only
holds `run_service`.

A custom-code evaluator carries a `code` field. When it runs, that code is executed. So the
real permission that `EDIT_EVALUATORS` grants, in the default configuration, is: *run this
Python on the host*. The role picker never says so.

## From evaluator to exec() {#exec}

The execution path is as direct as it sounds. The custom-code evaluator's stored `code` runs
through the SDK's local runner:

```python
# sdks/python/agenta/sdk/engines/running/runners/local.py  (abridged)
def run(self, ...):
    ...
    exec(code, environment)   # no sandbox, no import restrictions
```

A bare `exec()` with no restrictions: `import os, subprocess, socket` all work. Which runner
you get is decided by the registry, and the default — when
`AGENTA_SERVICES_CODE_SANDBOX_RUNNER` is unset — is this `LocalRunner`. The shipped
`env.oss.dev.example` and `env.ee.dev.example` both leave that variable commented out, so the
default any first-time operator runs is the unsandboxed one.

Agenta's self-host docs do warn, in their own words, that "any author who can create a
custom-code evaluator can run arbitrary code on the host." But that warning lives in the
infrastructure documentation. It is never cross-referenced against the Editor role's
description, where the actual decision — "should I grant this person Editor?" — is made.

## The fix that was reverted {#revert}

The part that turns this from a bug into a story: **it was fixed once, and then un-fixed.**

- **2026-06-11**, commit `e99bee5f` — *"sandbox custom-code evaluators by default
  (RestrictedPython runner)"*. The default runner became `restricted`, with `local` as an
  explicit, documented opt-in for already-trusted deployments. Correct posture: safe by
  default, dangerous by choice.
- **2026-07-13**, commit `2d539c65` — *"align code-evaluator runner default with the
  permissive-by-default posture"*. The default was reverted back to `local`, framed as
  reconciling a docs/code inconsistency — without noting that it undid the June security fix.

That second commit is the state that shipped on `main` until the disclosure. The lesson for
anyone maintaining this kind of project: a security default that gets reverted "to match the
docs" is a security regression wearing a tidy-up's clothes. A test that asserts *the default
runner is the sandboxed one* would have caught it; a docs-alignment PR would not.

## Reproduction {#repro}

I reproduced this end-to-end against a live, unmodified instance (`main` at the time, deployed
from the checked-in example env with only the required secrets filled in) over the public HTTP
API. Two things make a reproduction worth trusting: a **negative control** proving the
attacking account is genuinely non-privileged, and **verification from outside the request
path** proving the code really ran. Both are below.

### The negative control {#control}

Before claiming "a low-privilege role did this," you have to prove the role is low-privilege.
With the Editor account's API key, I tried to escalate myself to admin:

```http
POST /api/workspaces/{workspace_id}/roles/
Authorization: ApiKey <editor's key>

{"email": "editor-poc@test.agenta.ai", "role": "admin", ...}

HTTP/1.1 403 Forbidden
{"detail": "You do not have permission to perform this action. ..."}
```

`403`. The account cannot administer anything. It is exactly the content-level role it claims
to be — which is the whole point.

### Code execution, confirmed from outside the request {#verificacion}

The same account creates a custom-code evaluator (`POST /api/simple/evaluators/`) and invokes
it with a payload that runs `id`, records the hostname, and writes a marker file:

```http
POST /services/auto_custom_code_run/v0/invoke
Authorization: ApiKey <editor's key>

{"data": {"parameters": {"code": "import subprocess,socket\n..."}, ...}}

HTTP/1.1 200 OK
{"data": {"outputs": {
  "pwned_uid": "uid=10001(agenta) gid=10001(agenta) groups=10001(agenta)",
  "hostname": "6f4849ea0834"}}}
```

Trusting the API response alone is weak — it could be a mocked code path. So the proof runs
from the Docker host, entirely outside the request:

```bash
$ docker exec <services-container> hostname
6f4849ea0834                                   # matches

$ docker exec <services-container> cat /tmp/PWNED_VIA_HTTP_API.txt
{'pwned_uid': 'uid=10001(agenta) ...', 'hostname': '6f4849ea0834'}
```

Hostname and uid match. The code ran for real, inside the `services` container, as its
`agenta` user.

## Impact {#impacto}

Code execution in the `services` process means access to everything that process has. In the
default setup that includes the environment it runs with: database credentials, LLM provider
API keys, and the signing / encryption secrets. From there it's filesystem access and outbound
network from inside your perimeter.

The multi-tenant case is the sharp one. On any instance hosting more than one workspace or
project — the normal reason you self-host a platform like this — code execution in the shared
`services` process is a path to data and secrets belonging to projects the attacker was never
granted access to. The RBAC boundary that was supposed to separate tenants is enforced at the
API; once you're executing inside the service, you're underneath it.

The advisory scores it CVSS 3.1 **8.8, High**: `AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H` (CWE-862, CWE-94).
Given the multi-tenant case above — execution crossing the RBAC boundary into projects you were never
granted — I'd argue Scope is Changed (`S:C`), which scores higher; the published vector keeps Scope
Unchanged.

## Detection {#deteccion}

This is the part I care about. If you run Agenta today, you want to know whether this was ever
used, and you want an alert if a future regression — or a `local` opt-in someone forgot about —
reopens it. None of these rules detect the flaw; they detect its **traces**.

| Signal | Source | What it tells you | Noise |
|---|---|---|---|
| The `local` runner warning | services container logs | you are exposed right now | none — it's a config fact |
| Unexpected child process in `services` | container runtime (Falco/eBPF) | code is executing | low, if the baseline is clean |
| Custom-code evaluator by a non-admin | application / audit | who created the payload | low |

### The config smell is in your own logs {#smell}

Agenta already tells you. Every time a custom-code evaluator runs under the unsandboxed
default, the `services` container logs this, verbatim:

```
[WARN.] Custom-code evaluators are using the 'local' runner (default): user code
runs with raw exec() and no sandbox in this process. Set
AGENTA_SERVICES_CODE_SANDBOX_RUNNER=restricted or =daytona to harden a
shared/multi-tenant deployment.
```

If that line is in your logs, you are exposed — no exploitation required to care. Alert on it
as a posture check, not an incident:

```yaml
title: Agenta custom-code evaluator running on the unsandboxed 'local' runner
id: 7a1d0e2c-5b3f-4a9c-9e21-0b6a4f2d9c17
status: experimental
description: |
  Agenta's services container logs this warning whenever a custom-code evaluator
  executes under the default, unsandboxed 'local' runner. Its presence means code
  submitted through an evaluator runs with raw exec(). Fixed by setting
  AGENTA_SERVICES_CODE_SANDBOX_RUNNER=restricted or =daytona, and by upgrading to
  the patched release.
references:
  - https://github.com/Agenta-AI/agenta/security/advisories/GHSA-m9g3-hhhh-g2q6
author: Fray García
date: 2026-12-16
logsource:
  product: agenta
  service: services
detection:
  keywords:
    - "using the 'local' runner (default)"
  condition: keywords
falsepositives:
  - A deployment that has deliberately chosen 'local' on a single-tenant, fully trusted host
level: medium
```

### The unexpected child in the services container {#proceso}

The behavioural signal is a process the `services` container should never spawn. In normal
operation it runs Python and talks to the database and the LLM providers; it does not run
`sh`, `id`, `whoami`, `curl`, or `/bin/bash`. A runtime-security tool with container visibility
(Falco, or any eBPF agent) turns that into a rule — expressed here as Falco, because it's what
most people running Docker already have:

```yaml
- rule: Shell or recon binary in Agenta services container
  desc: >
    The Agenta services container executed a process outside its expected
    Python workload. Custom-code evaluators under the 'local' runner can spawn
    arbitrary processes via exec(); a shell or recon binary here is code execution.
  condition: >
    spawned_process and container
    and container.image contains "agenta"
    and proc.name in (sh, bash, dash, id, whoami, uname, curl, wget, nc, ncat, python3)
    and not proc.pname in (uvicorn, gunicorn, python, python3)
  output: >
    Unexpected process in Agenta services container
    (proc=%proc.cmdline parent=%proc.pname container=%container.name image=%container.image)
  priority: WARNING
  tags: [container, process, mitre_execution, T1059]
```

Tune the image match and the allowed parents to your deployment; the shape is "a binary the
service has no reason to run." Pair it with an egress rule: an outbound connection initiated by
the `services` container to anywhere that isn't your database or your model providers is the
same story from the network side.

### The evaluator a non-admin created {#evaluador}

If you have application or audit logging, the creation event carries the attribution the
container logs don't: a custom-code evaluator (`uri: agenta:builtin:auto_custom_code_run`)
whose `created_by_id` resolves to a user whose highest role is Editor or Annotator. On a team
where only senior engineers write evaluators, that's a clean signal. Correlate the creation
with the subsequent `POST /services/auto_custom_code_run/v0/invoke` from the same key and you
have the full sequence: who wrote the code, and when it ran.

## If you self-host Agenta {#mitigacion}

In order:

1. **Upgrade to 0.133.2 or later.** The patched release is the fix.
2. **Set the runner explicitly:** `AGENTA_SERVICES_CODE_SANDBOX_RUNNER=restricted` (or
   `daytona`, which executes the code outside the services container). Don't rely on the
   default being safe — that assumption is exactly what the June→July revert broke.
3. **Treat Editor as privileged** until you've confirmed your version gates custom-code
   evaluators above it. Don't hand it to anyone you wouldn't give a shell.
4. **Turn on the detections above**, starting with the `local`-runner log check — it's a
   one-line grep that tells you your current exposure.

## Conclusions {#conclusiones}

1. **The vulnerability was the gap between a role's name and its reach**, not only the missing
   sandbox. "Editor" read as content; it meant code execution. Any product with both an RBAC
   model and a code-running feature should ask, for every role: does this role's description
   tell the person granting it what it can actually do?
2. **A reverted security default is a security regression.** The fix existed for a month and
   was undone by a commit that read as housekeeping. The guardrail is a test that asserts the
   safe default, not a line in the docs.
3. **The best detection was already in the product's own logs.** Before writing a single rule,
   the services container was printing a warning that said, in plain words, "this is
   unsandboxed." Reading your own logs beats instrumenting for a threat you haven't modelled.

## Limitations {#limitaciones}

This is a write-up of my own coordinated disclosure, published after the fix shipped in 0.133.2
and the advisory went public; I've held the details until then. The reproduction was against
the default self-hosted OSS configuration — a deployment that has deliberately set a sandboxed
runner, or gated custom-code evaluators above Editor, is not exposed the same way. The
detection rules are written from the source behaviour and my lab instance, not from a
production SIEM at scale: validate the Falco baseline and the log fields against your own
deployment before trusting them, and treat the Sigma rule as a starting point for your
pipeline, not a drop-in. The CVSS figures are the reporter's and the advisory's estimates; your
environment decides the real severity.

## References {#referencias}

<ol class="refs">
<li><a href="https://github.com/Agenta-AI/agenta/security/advisories/GHSA-m9g3-hhhh-g2q6">GHSA-m9g3-hhhh-g2q6 — Read-only Viewer can execute arbitrary Python in the services container</a>. GitHub Security Advisory (Agenta).</li>
<li><a href="https://github.com/Agenta-AI/agenta">Agenta-AI/agenta</a>. Project repository. Fixed in release 0.133.2.</li>
<li><a href="https://github.com/zopefoundation/RestrictedPython">RestrictedPython</a>. The sandboxed runner Agenta shipped as default between the June fix and the July revert.</li>
<li><a href="https://www.daytona.io/">Daytona</a>. The out-of-container runner option (<code>AGENTA_SERVICES_CODE_SANDBOX_RUNNER=daytona</code>).</li>
<li><a href="https://falco.org/">Falco</a>. Runtime security; the container-process rule format used above.</li>
<li><a href="https://sigmahq.io/">SigmaHQ</a>. Rule format specification.</li>
<li><a href="https://attack.mitre.org/techniques/T1059/">T1059 — Command and Scripting Interpreter</a>. MITRE ATT&CK.</li>
</ol>
