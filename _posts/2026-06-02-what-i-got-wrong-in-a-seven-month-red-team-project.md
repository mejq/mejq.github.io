---
layout: post
title: "What I got wrong in a seven-month red team project"
date: 2026-06-02
description: I built four working tools and could not tell you whether any of them would have been caught.
categories: [red-team]
tags: [red-team, eurosky]
series: eurosky
part: 8
draft: true
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

Seven months, four tools, one chain that runs end to end. A C2 server and agent,
a privilege escalation module, a kernel driver, a ransomware prototype. They all
work. The chain does what I set out to make it do.

And I cannot tell you whether any of it would have survived contact with a
defender, because I never put one in the room.

This is the post I would want someone to read if they only read one. Each
earlier part has its own findings section listing what that step does not prove.
This one is about the mistakes that produced all of those gaps at once.

* toc
{:toc}

## I measured nothing

The project's central flaw is a category error. I treated "did the payload run?"
as the success criterion for every step.

Every result I recorded came from my own side of the engagement: a check-in in
the C2 console, an exit code, a `whoami` returning `nt authority\system`, a
directory full of `.aes` files. Not one measurement came from the target's
point of view. No EDR agent was ever installed. Sysmon was not running. Windows
event logs were not collected, shipped anywhere, or looked at afterwards. There
was no "after" at all.

So when I wrote that a technique was evasive, I was describing what I had
intended when I designed it, and then reporting that intention as a finding.
That is backwards, and it is the reason the original report contains sentences
like "bypasses most firewalls and network-based detection mechanisms" and
"evading EDR" about software that was never once run in the presence of either.
The series you have just read says "designed to" and "not tested against"
instead, everywhere, because that is all the evidence supports.

The irony is specific. Several of the design decisions I was proudest of (the
driver that registers no callbacks and creates no device object, the agent that
randomises its TLS fingerprint per beacon, the payload that resolves its imports
by hash) are precisely the decisions whose value can only be established by
measurement. Their whole purpose is to change what a sensor sees. Build them
without a sensor and you have built something you cannot evaluate.

**What I would do instead.** Sysmon with a real configuration on the target from
day one, forwarding to a collector. A free or trial EDR agent where licensing
allows. Full event log collection. And then, for every single step: run it,
collect what fired, write down the event IDs, the timestamps and the alert text,
and put that next to the offensive output. That turns "I think this is quiet"
into "this produced Sysmon 10 with GrantedAccess 0x1010 at 13:42:13", which is
a finding, and which is also the thing a defender can use.

## I built before I planned

The second failure is scheduling, and it caused the first one.

I started writing code almost immediately after the project was defined. There
was no dependency map, no phase gates, no deadlines per component. Development
of the C2, the loader, the kernel driver and the ransomware filled the available
time, and each of them expanded to meet it, because building offensive tooling
is interesting and infrastructure is not.

The concrete consequence was the lab. The plan needed an Active Directory
domain: a domain controller, several domain-joined hosts, a GSE control server,
an ESXi host. Licensing that many Windows Server and Professional instances for
a personal research lab cost more than I could justify. I found that out *in the
middle of the project*, not at the start, and by then there was no time left to
design around it.

So the environment collapsed to a VPN gateway and one standalone workstation,
and everything that depended on a network followed:

- The phishing step in part 2 captured a real session that was never used,
  because there was no internal network to enter. I bridged it with an assume
  breach decision.
- The "lateral movement" in part 6 was a loopback between two local accounts on
  the same machine.
- "Domain dominance" never happened. There was no domain.
- "All backups were purged" and "deployed across the servers" never happened.
  There were no backups and no servers.

Those last two sentences were in my report, in the overview, describing the
project. They describe the plan. I had written the summary against the plan and
never went back to reconcile it with what was built, which is how a report comes
to open with claims its own walkthrough contradicts forty pages later. Part 1 of
this series exists largely to separate those two columns properly.

**What I would do instead.** Requirements first; then a full infrastructure
survey, including licensing, *before any code is written*; then modular
development against dated milestones; then staged testing of each module in
isolation; then execution of the chain. With telemetry collection built into
every one of those stages rather than added at the end. The order matters
because the infrastructure survey is the step that kills your plan cheaply, in
week one, instead of expensively, in month four.

## I depended on tools I did not understand well enough

The kernel work in part 5 is the part of this project I learned the most from.
The token theft itself, meaning dynamic offset discovery, the `_EX_FAST_REF`
masking, the atomic swap and the reference handling, is mine, and I understand it.

Getting code into the kernel is not mine. That is `kdmapper`, downloaded,
public, and modelled in detail by every EDR vendor precisely because so many
intrusions use it. The most detectable component in my entire chain is the one I
did not write, and it sits directly underneath the one I am proudest of.

The same point applies, less dramatically, to `secretsdump.py` and `wmiexec.py`
in part 6. Using Impacket is a reasonable choice and I would make it again; the
difference is that I was never claiming those steps were stealthy.

There is also a sharper version of the dependency problem. I only got the driver
loaded after disabling the vulnerable driver blocklist, turning off the
hypervisor to take HVCI with it, and disabling Defender's real-time protection.
All three need administrator rights, all three are loud, and all three are
exactly the controls built to stop this. "It worked once the three protections
designed to prevent it were off" is a much smaller claim than the one I made.

**What I would do instead.** Either write the mapping myself, accepting it as a
multi-month project in its own right, or keep using the public tool and describe
the chain accurately: a known-detectable loader, requiring administrative
rights, requiring three documented protections to be disabled first.

## Smaller things I got wrong

Collected from the earlier parts, because the pattern across them is more
interesting than any one of them:

- **I described a loud technique as quiet.** Part 3 uses
  `NetLocalGroupAddMembers` and I wrote that it "bypasses detection mechanisms
  focused on raw SAM registry writes". True, and irrelevant: it generates
  Security event 4732, which is logged by default and widely alerted. The
  direct SAM write I avoided would have been *quieter*.
- **I shipped an authentication mechanism I never implemented.** The C2 agent in
  part 4 sends `Authorization` and `X-Session` headers on every request. The
  server validates neither. My C2 was open to anyone who could reach the port.
- **I overclaimed on cryptography.** Part 7 called RSA-4096 plus AES-256
  "mathematically impossible" to break, in a payload whose single AES key sits
  in cleartext in a process deliberately kept alive forever. Both statements are
  in the same report.
- **I called the OS CSPRNG "hardware-backed".** `CryptGenRandom` is not. The
  choice was correct; the description was invented and added nothing.
- **I misdescribed my own cleanup mechanism.** I wrote that returning
  `STATUS_UNSUCCESSFUL` from `DriverEntry` makes Windows scrub the driver from
  `PsLoadedModuleList`. A manually mapped driver was never in
  `PsLoadedModuleList`. It is `kdmapper` that frees the memory, in user mode.
- **I said DSE was disabled.** It was not. The vulnerable driver blocklist was.
  Different mechanism, and the distinction matters to anyone trying to detect
  the step.
- **I claimed multi-threaded encryption** in a sequential loop.

Looking at that list as a whole, almost every item is the same mistake wearing
different clothes: reaching for a stronger word than the evidence carried.
Nothing on the list is a technical error in the code. They are all errors in the
writing about the code, which turns out to be the part that determines whether
anyone can trust the rest.

## What was actually good

Three things, stated plainly, because a list of mistakes without them is not an
honest assessment either.

The chain is genuinely linear and each stage genuinely depends on the one
before. There is no step where I quietly granted myself something to make the
next step work — except the lab ACL in part 3, which is stated as a lab
configuration everywhere it appears.

The kernel component is real work. Dynamic offset discovery rather than
hardcoded offsets, correct `_EX_FAST_REF` handling, atomic exchange,
`ObfDereferenceObject` on the displaced token. Those details are the difference
between a driver that works and a driver that bugchecks a machine an hour later,
and getting them right required understanding why, not copying.

And the design weaknesses in part 7 were found by me, reviewing my own payload,
not pointed out by anyone. The single-key problem in particular is the kind of
thing that is obvious once written down and invisible while you are writing the
code.

## Where I go next

The honest conclusion of a project that could not measure its own evasiveness is
that I need to learn the other half of the discipline.

So the next thing on this blog is detection engineering. Specifically: build the
lab I should have built the first time, with Sysmon on a tuned configuration,
full event log collection and a SIEM, then replay each step of this chain against it
and write up what actually fired. The DLL drop and the service reload. The
handle open to LSASS. The registry writes that disable the driver blocklist. The
beacon interval distribution. The `.aes` files appearing.

Every part of this series has a "detection and defense" section written from
reading rather than from measurement, and every one of them ends with some
version of "I did not test this". Those sections are a list of hypotheses. The
next series tests them.

That is also the more useful skill. There are a lot of people who can write a
loader. There are fewer who can tell you what it looks like from the other side,
and that is the question every organization actually needs answered.
