---
layout: post
title: "EuroSky: emulating Scattered Spider against a fictional airline"
date: 2026-05-26
description: What I set out to build over seven months, what I actually built, and why the two are not the same.
categories: [red-team]
tags: [red-team, windows-internals, malware-analysis, eurosky]
series: eurosky
part: 1
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

For seven months during my internship at CyberStruggle I built an adversary
emulation project: pick a real threat group, copy how they work, and run the
whole chain end to end against a target I set up myself. The group was
Scattered Spider. The target was a fictional airline I called EuroSky Aviation.

I wrote four tools from scratch: a command-and-control server and agent, a DLL
hijacking module, a kernel driver that steals access tokens, and a ransomware
prototype. I chained them into one attack path, from a phishing page to
encrypted files.

This post is the map. It covers what the project was for, who Scattered Spider
are and which of their behaviors I copied, what the lab was supposed to look
like versus what it ended up being, and how the four tools fit together. The
posts that follow take one link in the chain each.

The plan and the result differ quite a lot, and the gap between them is where
most of what I learned sits.

* toc
{:toc}

## What I was trying to do

Three goals:

1. Run a full attack lifecycle that maps to specific MITRE ATT&CK techniques,
   rather than a list of unconnected exploits.
2. Write the tooling myself instead of using Cobalt Strike, Metasploit or a
   public loader, so that I would have to understand each mechanism rather than
   configure it.
3. Reach kernel execution through a Bring Your Own Vulnerable Driver chain
   without crashing the machine.

The second goal is the one that shaped everything else. Every tool in this
series is mine, which is why the series spends as much time on design mistakes
as on what worked.

## The group I copied: Scattered Spider

In the scenario I gave the group the name Blacktail, but the behavior is
Scattered Spider's, as described in the joint CISA/FBI advisory
[AA23-320A](https://www.cisa.gov/news-events/cybersecurity-advisories/aa23-320a)
and its [July 2025 update](https://www.ic3.gov/CSA/2025/250729.pdf). ATT&CK
tracks the group as [G1015](https://attack.mitre.org/groups/G1015/); it is also
reported as UNC3944, Octo Tempest and Muddled Libra.

They are financially motivated, and what distinguishes them is that their
initial access is almost entirely social. The advisory describes actors who
gather credentials and personal data, perform SIM swaps, and then phone IT help
desks to have passwords and MFA tokens reset. Alongside that sit lookalike
domains, phishing pages behind an adversary-in-the-middle proxy, and MFA
fatigue. They do not usually need a memory corruption bug to get in; they ask
someone for the code.

After that they tend to live off the land, using WMI, PowerShell and native
administrative protocols, and go after credentials in LSASS memory and SAM
hives, then move laterally with what they find. The 2023 advisory covers
activity against the commercial facilities sector, and the 2025 update adds
further social engineering techniques along with ransomware used to exfiltrate
data and encrypt systems.

One qualification. I emulated the technical half of that playbook, because the
social half cannot be practised against a lab. There was no help desk to call
and no employee to deceive, so every claim in this series about initial access
rests on a proxy I phished myself.

The behaviors I picked up for the emulation:

| Behavior | Where it appears in this series |
|---|---|
| Lookalike domain + AiTM phishing proxy, MFA bypass | Part 2 |
| DLL hijacking against a weakly permissioned service | Part 3 |
| Custom C2 over HTTPS, outbound only, browser-shaped traffic | Part 4 |
| BYOVD for kernel access and SYSTEM | Part 5 |
| LSASS and SAM credential dumping, pass-the-hash | Part 6 |
| Custom ransomware with API hashing | Part 7 |

### MITRE ATT&CK coverage

The chain as executed maps to these techniques. Each post repeats the relevant
rows with more detail.

| Tactic | Technique | ID |
|---|---|---|
| Initial Access | Phishing | T1566 |
| Initial Access | Valid Accounts | T1078 |
| Credential Access | Modify Authentication Process | T1556 |
| Persistence / Priv. Esc. | Hijack Execution Flow: DLL Search Order Hijacking | T1574.001 |
| Command and Control | Application Layer Protocol: Web Protocols | T1071.001 |
| Privilege Escalation | Exploitation for Privilege Escalation | T1068 |
| Defense Evasion | Impair Defenses: Disable or Modify Tools | T1562.001 |
| Persistence | Scheduled Task/Job | T1053.005 |
| Credential Access | OS Credential Dumping: LSASS Memory | T1003.001 |
| Collection | Archive Collected Data | T1560.001 |
| Exfiltration | Exfiltration Over C2 Channel | T1041 |
| Impact | Data Encrypted for Impact | T1486 |

## The lab: what I planned and what I got

This is where the project diverges from the write-up it could have been.

The plan was a small enterprise network: a VPN gateway at the perimeter, a
Windows workstation for the victim user (`bob`), an Active Directory domain
controller behind it, a simulated Ground Support Equipment control server, and
a VMware ESXi host. That topology would have supported the parts of the
Scattered Spider playbook that matter most in a real intrusion: domain
dominance, lateral movement across hosts, destroying backups, and encrypting
virtual machines at the hypervisor.

What I actually built was a VPN gateway and one standalone Windows
workstation.

Two reasons, neither of them technically interesting:

1. **Licensing.** A working AD domain needs several machines on Windows
   Professional or Server editions. Licensing that for a personal research lab
   was more than I could justify.
2. **Time.** Writing the C2, the loader, the kernel driver and the ransomware
   consumed most of the seven months. The infrastructure kept getting pushed
   back, and then there was no time left for it.

The second reason is a planning failure, not a constraint, and I come back to
it in the last post.

There was a further consequence. Because the domain controller never existed,
the initial access step and the rest of the chain could not actually be
connected: capturing a VPN session in a phishing proxy does not, by itself,
give me a shell on a workstation that is not domain-joined. I bridged that gap
with an assume breach decision. I treated the captured VPN credentials as
equivalent to the local account on the workstation and started the next stage
over SSH.

That bridge is a simulation artifact. Everything from part 3 onward was
executed for real on the workstation; the handoff from part 2 to part 3 was
not.

### What this means for the claims in this series

The report I wrote at the end of the project contains sentences like "domain
dominance was finalized through Pass-the-Hash attacks", "all backups were
purged" and "a ransomware payload was deployed across the servers". None of
those happened; they describe the plan rather than the result.

What happened is this, on a single workstation:

| Planned | Realized |
|---|---|
| Phishing → VPN → internal network | Phishing proxy captured a session; the pivot into the host was assumed, not executed |
| Domain dominance over an AD forest | Local administrator, then SYSTEM, on one standalone workstation |
| Lateral movement across several hosts | Pass-the-hash executed against the same host (a loopback pivot) |
| Backups purged, ESXi datastores encrypted | Three user folders encrypted on one machine |
| Payloads evade EDR | No EDR product was ever installed or tested against |

That last row deserves its own sentence, because it is the one I would most
want a reader to hold on to. I designed several things to be evasive: JA3
fingerprint impersonation in the C2 agent, API hashing in the ransomware,
jittered beacons inside working hours. I never measured any of it. There was no
EDR agent on the target and no telemetry collection on the defensive side, so I
have no evidence about what any product would have caught. Where this series
says "designed to evade", read it as a statement about intent rather than a
measured result.

## How the four tools connect

![Four stages of the chain, each feeding the next: the C2 server tasks the
agent on the workstation; the DLL hijacking module provides the foothold and
local administrator rights; the BYOVD rootkit raises that to SYSTEM; the
ransomware runs last with SYSTEM authority.](/assets/img/eurosky/chain.svg)

In execution order:

### 1. The DLL hijacking module

This is the foothold. A privileged Windows service on
the workstation tries to load a DLL that does not exist on disk. I give it one.
When the service restarts, my DLL runs inside it and adds `bob` to the local
Administrators group. The result of this stage is local administrator, not
SYSTEM. That matters for what comes next.

### 2. The C2 server and agent

These provide operational control. A Flask listener on my
attacker machine, and a Python agent compiled with Nuitka on the target, which
beacons out over HTTPS on an interval that varies and respects working hours.
Everything is agent-initiated and outbound. Payload content is encrypted with
Fernet inside the TLS tunnel, so the server operator's commands are not
readable from the TLS session alone.

### 3. The BYOVD rootkit

This turns local administrator into SYSTEM. Administrator
rights let me load a driver; the driver I load is a legitimately signed but
vulnerable third-party one, and through it I map my own unsigned driver into
kernel memory. That driver walks the kernel's process list, finds the access
token of the SYSTEM process, and swaps it into my own process. After this step
the shell is `NT AUTHORITY\SYSTEM`.

### 4. The ransomware prototype

This is the impact stage, and it needs SYSTEM only
because the steps before it — disabling Defender, dumping LSASS — do. It
encrypts files with AES-256-CBC under a single symmetric key per run, wrapped
with an embedded RSA-4096 public key. That "single" is a weakness, and part 7
is mostly about why.

Two supporting steps run alongside these four and appear in the table above.
Once the shell was SYSTEM, a scheduled task (T1053.005) was registered so the
agent survived a reboot. Before encryption, documents from the user's Desktop
and Documents folders were collected into a single archive (T1560.001) and
posted out over the C2 channel, which is the exfiltration half of a
double-extortion pattern.

The chain is linear and each stage genuinely depends on the one before it,
which is the part of the project I am happy with.

## What a defender watches for

Each post in this series ends with the detection signals for its own step. Read
across the chain, three of them stand out, because they fire early and they are
cheap to collect.

- **A non-administrative account writing an executable file into a service
  directory.** Sysmon Event ID 11 scoped to `C:\Program Files\` catches the
  foothold in part 3 before anything runs, and the writable ACL that made it
  possible is findable in advance with a quarterly permissions scan.
- **Changes to the controls that have to come off first.** Registry writes
  under `...\Control\CI\Config`, `bcdedit /set hypervisorlaunchtype off`, and
  `Set-MpPreference -DisableRealtimeMonitoring` are each a single
  high-confidence alert, and the kernel step in part 5 needs all three.
- **A handle opened to `lsass.exe` with read access.** Sysmon Event ID 10 with
  a `GrantedAccess` mask permitting memory reads is the highest-value single
  detection on Windows, and part 6 cannot be done without triggering it.

None of these depend on recognising my tooling, which is the point: they key on
actions the chain cannot avoid rather than on files it could change. I did not
measure any of them during the engagement, and part 8 is about why that
matters.

## The series

Each post stands on its own. If you only read one, read the last.

1. **This post**: the plan, the actor, the lab and its gaps.
2. [**Phishing past TOTP MFA with an adversary-in-the-middle
   proxy**](/posts/phishing-past-totp-mfa-with-an-aitm-proxy/): why a
   time-based code does not stop a proxy, and what an Evilginx2 phishlet
   actually does.
3. [**Phantom DLL hijacking in a SYSTEM
   service**](/posts/phantom-dll-hijacking-in-a-system-service/): the `NAME NOT
   FOUND` finding in Procmon, the permission mistake that made it work, and why
   the payload does not live in `DllMain`.
4. [**Building a small
   C2**](/posts/building-a-small-c2-beaconing-encryption-tls-fingerprints/):
   beaconing, two layers of encryption, TLS fingerprint impersonation, and the
   authentication I left unimplemented on the server.
5. [**Kernel token theft via
   BYOVD**](/posts/kernel-token-theft-via-byovd-ex-fast-ref/): `_EPROCESS`,
   `_EX_FAST_REF`, why the swap is atomic, and the three protections I had to
   turn off to make it work.
6. [**From SYSTEM to
   hashes**](/posts/from-system-to-hashes-lsass-sam-pass-the-hash/): LSASS
   minidumps, registry hives, offline analysis, and pass-the-hash against
   myself.
7. [**Anatomy of a hybrid-encryption ransomware
   prototype**](/posts/anatomy-of-a-hybrid-encryption-ransomware-prototype/):
   the file format, and the design weaknesses that would let a responder undo
   it.
8. [**What I got wrong in a seven-month red team
   project**](/posts/what-i-got-wrong-in-a-seven-month-red-team-project/): the
   post the rest of the series is building towards.

The code stays private. These posts contain short excerpts to show a mechanism,
not anything you could compile.
