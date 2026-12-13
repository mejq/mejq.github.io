---
layout: post
title: "What I got wrong in a seven-month red team project"
date: 2026-06-02
description: I built four working tools and could not tell you whether any of them would have been caught.
categories: [red-team]
tags: [red-team, eurosky]
series: eurosky
part: 8
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

Over seven months I built four working tools and chained them end to end: a C2
server and agent, a privilege escalation module, a kernel driver and a
ransomware prototype. The chain does what I set out to make it do. What I
cannot tell you is whether any of it would have survived contact with a
defender, because I never put one in the room.

This is the post I would want someone to read if they only read one. Each
earlier part has its own findings section listing what that step does not prove.
This one is about the mistakes that produced all of those gaps at once.

* toc
{:toc}

## I measured nothing

The central flaw of the project was treating "did the payload run?" as the
success criterion for every step.

Every result I recorded came from my own side of the engagement: a check-in in
the C2 console, an exit code, a `whoami` returning `nt authority\system`, a
directory full of `.aes` files. Not one measurement came from the target's
point of view. No EDR agent was ever installed, Sysmon was not running, and
Windows event logs were never collected, shipped anywhere or looked at
afterwards.

So when I wrote that a technique was evasive, I was describing a design
intention and reporting it as a finding. That inversion is why the original
report contains sentences like "bypasses most firewalls and network-based
detection mechanisms" and "evading EDR" about software that was never once run
in the presence of either.
The series you have just read says "designed to" and "not tested against"
instead, everywhere, because that is all the evidence supports.

The irony is specific. Several of the design decisions I was proudest of (the
driver that registers no callbacks and creates no device object, the agent that
randomises its TLS fingerprint per beacon, the payload that resolves its imports
by hash) are precisely the decisions whose value can only be established by
measurement. Their whole purpose is to change what a sensor sees. Built without a sensor present, they cannot be evaluated at all.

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
time, and with no milestone forcing the infrastructure to be ready by a given
date, it kept moving to the back of the queue.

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
- "Domain dominance" never happened, because there was no domain.
- "All backups were purged" and "deployed across the servers" never happened.
  There were no backups and no servers.

Those last two sentences were in my report, in the overview, describing the
project, and they describe the plan. I had written the summary against the plan
and never went back to reconcile it with what was built, which is how a report comes
to open with claims its own walkthrough contradicts forty pages later. Part 1 of
this series exists largely to separate those two columns properly.

**What I would do instead.** Requirements first; then a full infrastructure
survey, including licensing, *before any code is written*; then modular
development against dated milestones; then staged testing of each module in
isolation; then execution of the chain. With telemetry collection built into
every one of those stages rather than added at the end. The order matters because an infrastructure survey kills an unworkable plan in
week one rather than in month four.

## I depended on tools I did not understand well enough

The kernel work in part 5 is the part of this project I learned the most from.
The token theft itself, meaning dynamic offset discovery, the `_EX_FAST_REF`
masking, the atomic swap and the reference handling, is mine, and I understand it.

Getting code into the kernel is not mine. That is `kdmapper`, downloaded,
public, and modelled in detail by every EDR vendor precisely because so many
intrusions use it. The most detectable component in the chain is the one I did not write, sitting
directly underneath the one I am proudest of.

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

## What held up

Four things, because a list of mistakes without them is not an honest
assessment either.

**The chain is real.** Each stage genuinely depends on the one before it, and
there is no point where I quietly granted myself a capability to make the next
step work. The one exception is the writable ACL in part 3, which I set up
myself, and which is labelled as a lab configuration in every place it appears
rather than presented as something I found. A chain that only holds together
because of an undisclosed shortcut is not a chain, and keeping that line
visible mattered more to me than making the result sound cleaner.

**The kernel component is the real work of the project.** Dynamic offset
discovery instead of hardcoded offsets, correct `_EX_FAST_REF` masking, an
atomic exchange rather than a plain write, and `ObfDereferenceObject` on the
displaced token. Those four details are the difference between a driver that
works and a driver that bugchecks the machine an hour later under load, and
none of them can be copied without understanding why they are there. A
structure that encodes a reference count inside the low bits of a pointer does
not forgive a plain write, and working out why was most of the effort.

**I found my own design weaknesses.** The single-symmetric-key problem in part
7 was not pointed out by a reviewer. I went looking for it, in my own payload,
after the payload already worked. A key that is generated once per run and kept
in a process deliberately engineered never to exit undoes the entire asymmetric
layer that exists to protect it, and that is the kind of flaw that is obvious
written down and invisible while you are writing the code. Finding it meant
reading my own work as an incident responder would, which is a different habit
from building.

**I wrote the limits down.** Every post in this series carries a findings
section stating what that step does not prove, and several of them contradict
claims in my original report. Nothing was quietly dropped. Revising my own
conclusions in public cost me the stronger version of the story, and the weaker
version is the one that is true.

## Where my claims outran my evidence

Three more from the earlier parts, kept together because the pattern across them
matters more than any one of them:

- **I described a loud technique as quiet.** Part 3 uses
  `NetLocalGroupAddMembers`, and I wrote that it "bypasses detection mechanisms
  focused on raw SAM registry writes". True, and irrelevant: it generates
  Security event 4732, which is logged by default and widely alerted. The direct
  SAM write I avoided would have been *quieter*.
- **I shipped an authentication mechanism I never implemented.** The C2 agent in
  part 4 sends `Authorization` and `X-Session` headers on every request and the
  server validates neither, so my C2 was open to anyone who could reach the
  port.
- **I overclaimed on cryptography.** Part 7 called RSA-4096 plus AES-256
  "mathematically impossible" to break, in a payload whose single AES key sits
  in cleartext in a process deliberately kept alive forever. Both statements are
  in the same report.

Separately, four technical descriptions in the report were simply wrong: the
randomness source, what `kdmapper` actually disables, what happens to a manually
mapped driver's memory, and a threading claim about a sequential loop. [Part
5](/posts/kernel-token-theft-via-byovd-ex-fast-ref/) and [part
7](/posts/anatomy-of-a-hybrid-encryption-ransomware-prototype/) correct each of
them where it belongs, with the mechanism explained properly.

The three above are one mistake repeated: reaching for a stronger word than the
evidence carried. None of them is an error in the code. They are errors in the
writing about the code, which turns out to determine whether anyone can trust
the code.

## Where I go next

The honest conclusion of a project that could not measure its own evasiveness is
that I need to learn the other half of the discipline.

So the next thing on this blog is detection engineering. Specifically: build the
lab I should have built the first time, with Sysmon on a tuned configuration,
full event log collection and a SIEM, then replay each step of this chain against it
and write up what actually fired. The DLL drop and the service reload. The
handle open to LSASS, the registry writes that disable the driver blocklist,
the distribution of beacon intervals, and the `.aes` files appearing.

Every part of this series has a "detection and defense" section written from
reading rather than from measurement, and every one of them ends with some
version of "I did not test this". They are a list of hypotheses, and the next
series is where I test them.

It is also the more useful skill. Plenty of people can write a loader; fewer
can say what it looks like from the other side, which is the question an
organization actually needs answered.
