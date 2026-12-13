---
layout: post
title: "Building a small C2: beaconing, double encryption and TLS fingerprints"
date: 2026-05-29
description: A Flask listener and a compiled Python agent, and the server-side authentication I never wrote.
categories: [red-team]
tags: [red-team, malware-analysis, eurosky]
series: eurosky
part: 4
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

By this point in the chain I had local administrator on one workstation and was
driving it through an interactive shell. That is fine for three commands and
bad for anything longer: no task history, no queuing, nothing to come back to
after a reboot.

So I wrote a command-and-control framework. A Flask server on the attacker side,
a Python agent compiled to a native binary on the target, HTTPS between them
with a second layer of encryption inside, and a beacon interval that changes
with the time of day.

It works. It also has a hole in it that I did not notice until I sat down to
write the report, and the hole is covered further down.

* toc
{:toc}

## Context

Part 3 ended with `bob` in the local Administrators group. This post is the
operational plumbing that the next three parts run through: the kernel driver
in part 5, the credential dumping in part 6 and the ransomware in part 7 are all
delivered and tasked over this channel.

## Background: what a beacon has to solve

An implant on a target machine has a scheduling problem and a traffic problem.

The scheduling problem: the operator is not always watching, and the agent
cannot listen for inbound connections, because inbound is what firewalls are
for. The standard answer is to invert it. The agent calls out on an interval,
asks "anything for me?", does whatever came back, and posts the result. Every
connection is outbound and agent-initiated.

The traffic problem: that call-out has to not look like an implant calling out.
Two things give it away. The first is rhythm — a request exactly every 60
seconds for three days is not a person browsing. The second is the TLS
handshake, which is where fingerprinting comes in.

Before any HTTP exists, a TLS client sends a ClientHello announcing its
supported cipher suites, extensions, elliptic curves and point formats, in a
specific order. That combination is remarkably stable per library and version,
and hashing it gives a short fingerprint. JA3 is the common one. Python's
`requests` has a JA3 that says "this is Python"; so does Go's standard library,
and curl, and every other client. A network sensor that keeps a list of
fingerprints seen on the network can flag a Python-shaped TLS handshake going
to an unfamiliar host without decrypting anything at all.

## What I built

### The server

A Flask application on port 5000, TLS with a self-signed certificate, and five
endpoints:

| Endpoint | Purpose |
|---|---|
| `POST /api/beacon` | Heartbeat; returns the next task if there is one |
| `POST /api/push_task` | Operator queues a task for an agent |
| `POST /api/result` | Agent returns task output |
| `POST /api/upload` | File exfiltration, multipart |
| `GET /api/download/<file>` | Second-stage payload delivery |

State lives in two JSON files, `agents.json` (last seen, IP, user-agent, last
result) and `tasks.json` (a per-agent queue), with no database behind them. For
a handful of agents this is enough machinery, and it keeps the whole server
readable in one sitting.

Task types are `shell`, `powershell`, `download` and `sleep`. PowerShell tasks
are UTF-16LE encoded and passed via `-EncodedCommand` with a hidden window,
which is both the standard approach and one of the most heavily alerted
patterns in Windows logging.

### The agent

Python, compiled with Nuitka into a standalone executable:

```
python -m nuitka --standalone --onefile \
    --include-data-files=server.crt=server.crt \
    --include-data-files=.env=.env \
    --include-package=cryptography --include-package=curl_cffi \
    --windows-disable-console Agent.py
```

The agent keeps its identity in `%APPDATA%\.c2_agent_id`, generating a short
UUID on first run, so it survives restarts without re-registering. It retries
with exponential backoff, three attempts, jittered.

### Two layers of encryption

Traffic is HTTPS, and inside the HTTPS the JSON payload is encrypted again with
Fernet (AES-128-CBC with an HMAC-SHA256), keyed from a `FERNET_KEY` in a `.env`
file that has to match on both ends. The agent sends `{"data": "<fernet blob>"}`
and the server decrypts it.

The second layer exists because of TLS interception. In a corporate network
with an inspecting proxy, the TLS session terminates at the proxy, which then
sees plaintext; with Fernet underneath, the proxy sees ciphertext instead. It
does not hide that communication is happening or where it goes, but the
commands and their output stay confidential.

The cost of this design is that the key is static, shared, and shipped inside
the agent binary. Anyone who recovers the binary recovers the key, and with it
every captured session. There is no key exchange.

### JA3 impersonation

Instead of `requests`, the agent uses `curl-cffi`, which drives a build of curl
that can reproduce a chosen browser's TLS handshake. Three profiles are
configured — Chrome 136 on Windows, Safari on macOS, Safari on iOS — and one is
chosen at random for every beacon, along with matching HTTP headers
(`Sec-Ch-Ua`, the `Sec-Fetch-*` family and so on).

### Working-hours jitter

The beacon interval depends on the clock:

| Window | Base interval | Jitter |
|---|---|---|
| 09:00–17:00 | 10–30 s | ±10% |
| 17:00–09:00 | 20–90 s | ±10% |

The idea is to be chattier when there is cover traffic from real users, and
quieter overnight when a single host talking to the internet stands out.

## Self-critique

Reviewing my own code while writing the report turned up more than the
engagement did.

**The server does not authenticate anything.** The agent sends an
`Authorization: Bearer <agent_id>` header and an `X-Session` UUID on every
request. The server reads neither. There is no check that the `agent_id` in the
body matches the one in the header, no check that a session was ever issued, no
check of any kind. Anyone who can reach port 5000 and guess or observe an agent
ID can queue tasks to my implants, read their results, and download the
second-stage payloads from `/api/download/`. The headers are decoration. I built
an authentication mechanism, transmitted it faithfully, and then never wrote the
five lines on the server that would make it mean something.

Against a real target this would be the most serious finding in the project. A
red team C2 server is, by construction, a box that executes commands on the
client's machines, so leaving it open to whoever finds it is a safety problem
rather than a style problem.

**The certificate is self-signed, and the agent is told to accept it.**
Acceptable in a lab and wrong anywhere else, because the agent will accept any
certificate, so anyone able to intercept the connection can impersonate the C2
server. A real deployment needs a proper certificate and pinning.

**Debug `print()` calls were left in the beacon handler.** They go to the
server's console, not the target, so this is tidiness rather than opsec. It is
still the kind of thing that ends up in a screenshot.

**`run_dynamic_python()` exists and is unused.** A function that executes
arbitrary Python sent from the server, wired up and never called by the normal
task flow. Dead code in an implant is attack surface with no benefit.

**None of the evasion was measured.** No network sensor was deployed. Nobody
captured my traffic and tried to fingerprint it. The JA3 impersonation and the
jitter are designed to blend in; whether they do, I cannot say. My report
claimed the framework "bypasses most firewalls and network-based detection" and
"successfully blends with normal web traffic". Those sentences describe an
intention. The correct version is: the framework is designed to be outbound-only
and browser-shaped, and this was never tested against any detection product.

## Detection and defense

**Fingerprint the TLS client, and prefer JA4 to JA3.** JA3 is weak against
exactly the technique used here, because curl-cffi reproduces a target
fingerprint closely enough to match. JA4 and its relatives include more of the
handshake and are harder to spoof completely. More useful than either: a
mismatch between the TLS fingerprint and the HTTP headers. An agent that
presents a Chrome handshake and then a Safari user-agent, or whose header
*order* is not Chrome's, is detectable even when each half looks right on its
own. My agent randomises its profile per beacon, which means the same source
host presents three different browser identities in a minute. No real browser
does that.

**Analyse beacon intervals, not just destinations.** Even jittered beacons are
periodic. Plotting connection timestamps per source-destination pair and looking
for a tight distribution of inter-arrival times finds this quickly, and ±10% is
not much noise. The working-hours switch is itself a signal: a pair whose
interval distribution shifts at 09:00 and 17:00 is not a human.

**Regular POSTs to a new destination.** A workstation repeatedly POSTing small
payloads to an IP address with no DNS name, no reputation and no history is a
strong indicator regardless of what the TLS looks like. The content being
encrypted twice does not hide the pattern.

**Alert on encoded PowerShell from unusual parents.** The tasking uses
`powershell.exe -NonInteractive -NoProfile -EncodedCommand` with a hidden
window, which is well covered by Script Block Logging (4104) and process
creation events (Sysmon 1 / Security 4688).

**Certificate anomalies.** A self-signed certificate on a non-standard port,
with an IP address rather than a hostname in the subject, is unusual in
corporate traffic and visible to any TLS-aware sensor without decryption.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 |
| Command and Control | Data Obfuscation: Protocol Impersonation | T1001.003 |
| Command and Control | Encrypted Channel: Symmetric Cryptography | T1573.001 |
| Command and Control | Ingress Tool Transfer | T1105 |
| Exfiltration | Scheduled Transfer | T1029 |
| Defense Evasion | Obfuscated Files or Information | T1027 |
| Execution | Command and Scripting Interpreter: PowerShell | T1059.001 |
| Exfiltration | Exfiltration Over C2 Channel | T1041 |

The browser impersonation in this post is T1001.003; the working-hours
beaconing window is T1029, which covers restricting transfer to certain times
of day so it blends with normal activity.

Next: using the administrator rights from part 3 to load a driver, and the
kernel structure that turns that into SYSTEM.
