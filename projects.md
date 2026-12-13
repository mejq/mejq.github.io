---
layout: page
title: Projects
permalink: /projects/
---

## Malware behaviour analysis with an LLM-based agent

*TÜBİTAK 2209-A research proposal, 2026 first-period call. Nine months, single
researcher.*

Sandbox reports and disassembly tell you what a sample did. Turning that into
"which step of an attack is this, and how dangerous is it" is still manual
work. Recent papers show language models can summarise sandbox reports, but
most of them use a single evidence source and measure accuracy against
family-level labels, because technique-level ground truth for real binaries
barely exists.

The proposal is an agent that orchestrates static and dynamic analysis tools
itself, maps the resulting evidence to MITRE ATT&CK techniques, and produces a
report in which **every claim must cite an evidence ID**. The point is not the
agent. The point is measuring whether its inferences are true.

Three contributions:

1. **Combined evidence, separated by ablation.** Static only, dynamic only, and
   both, compared on the same samples, so the contribution of each source can
   be isolated rather than assumed.
2. **A hand-built gold reference.** At least 15 Windows PE samples reverse
   engineered manually, technique by technique, each technique recorded with
   the code or behaviour it rests on. Frozen before the agent is ever run, and
   independent of the agent's own inputs.
3. **An unsupported-claim rate.** Output is split into atomic claims and each
   one is checked against the evidence it cites. Citing a valid evidence ID is
   not enough; the evidence has to actually support the claim. A persistence
   claim needs a run key being modified, not merely a registry write.

Evaluation set: at least 150 labelled samples from at least 10 families
(ransomware, RAT, infostealer, loader), with a separate 15-sample development
set so the gold set is never used for tuning. Four experiments test three
hypotheses with Friedman and Holm-corrected Wilcoxon tests, weighted kappa and
Spearman correlation for the danger-score agreement, and bootstrap confidence
intervals throughout. Every configuration runs three times, because model
output is known to be inconsistent on identical input.

Only open-weight models, run locally. No training and no fine-tuning: the
agent's behaviour comes from prompt design and a rule set. Samples and raw
telemetry never leave the isolated analysis environment; only anonymised
evidence summaries go to the university's GPU infrastructure. The agent can
call predefined tool interfaces and cannot execute arbitrary commands, which is
a deliberate answer to the missing guardrails reported in agentic reverse
engineering systems.

This is the opposite side of the EuroSky work, which is the reason for it.

## EuroSky Aviation adversary emulation

*CyberStruggle internship, 2025–2026. Seven months.*

A red team project emulating Scattered Spider against a fictional airline, with
four tools written from scratch: an adversary-in-the-middle phishing proxy, a
phantom DLL hijack in a SYSTEM service, a small command-and-control server and
agent, kernel token theft through a vulnerable driver, credential dumping and a
ransomware prototype.

Written up across [eight posts](/posts/eurosky-emulating-scattered-spider/),
including one on what the project failed to measure and why that limits every
claim in it. The code is private; the posts describe mechanisms and detection,
not payloads.

## Ansible-based cybersecurity testing environment

*In progress. Ansible, Python, VirtualBox.*

An automation platform that stands up controlled security scenarios inside an
isolated, enterprise-like virtual infrastructure. The interesting part is the
execution model: scenario stages declare their prerequisites, and the workflow
coordinates them according to those dependencies and the current execution
state, instead of running a fixed script.

What it is building towards is telemetry. Collecting and analysing security
events from the environment is what turns a scenario from "the attack ran" into
"here is what a defender saw", which is the gap the EuroSky work ran into and
the reason this project exists.

<!-- CHECK: when the telemetry collection works, a post on it would carry the
     detection-engineering direction promised at the end of the EuroSky
     series. -->

## Vulnerable lab environments and training scenarios

*CyberStruggle.*

Deliberately vulnerable applications and environments for studying web
application weaknesses in a controlled setting, covering broken access control
and IDOR, path traversal, insecure custom class loading, and other insecure
application behaviour. Built as hands-on exercises: each scenario is meant to
be found, exploited and then remediated by the person working through it,
rather than demonstrated.
