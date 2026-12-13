---
layout: post
title: "From SYSTEM to hashes: LSASS, SAM and pass-the-hash"
date: 2026-05-31
description: Dumping credentials with a signed Microsoft DLL, and authenticating as a user whose password I never learned.
categories: [windows-security]
tags: [red-team, windows-internals, eurosky]
series: eurosky
part: 6
draft: true
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

SYSTEM is not the goal. SYSTEM is what lets you read the two places Windows
keeps credentials: the memory of the Local Security Authority process, and the
registry hives that back the local account database.

This step took both, analysed them off the machine, and then used what came out
to authenticate as a different account without ever knowing that account's
password.

* toc
{:toc}

## Context

Part 5 ended with a shell running as `NT AUTHORITY\SYSTEM`. Everything here
requires that. The output feeds part 7, which is the impact stage.

One honest framing note up front. In the plan, this step was lateral movement:
dump credentials on one host, authenticate to the next. There was no next host.
What I did instead was treat separate local accounts on the same workstation as
if they were accounts in different departments, and move between them. The
mechanics of pass-the-hash are identical. The distance travelled is zero.

## Background

### Where the credentials are

**LSASS.** `lsass.exe` implements authentication. To support single sign-on it
keeps material for logged-on sessions in its memory: NTLM hashes, Kerberos
tickets, and depending on configuration and protocol, more. Anything with debug
rights or SYSTEM can open the process and read it. That is not a bug; it is what
the process is for. The defences against it are about making the process harder
to open, not about removing the secrets.

**SAM, SYSTEM, SECURITY.** The local account database lives in the `SAM` hive.
The hashes in it are encrypted, with a key derived from material in the `SYSTEM`
hive — the bootkey. The `SECURITY` hive holds LSA secrets, including service
account passwords and DPAPI master keys. With all three you can decrypt local
account hashes offline, on your own machine, at leisure.

### What a hash is good for

An NTLM hash is `MD4(UTF-16LE(password))`. Unsalted, no iteration — this is a
1990s design and it has not changed, for compatibility reasons.

The important property is not that it is weak to cracking. It is that in NTLM
authentication, the hash *is* the credential. The protocol never sends the
password; it proves knowledge of the hash through a challenge-response. So an
attacker holding the hash can complete authentication without ever recovering
the password. That is pass-the-hash, and it is a protocol property, not an
exploit. There is no patch for it, which is why the mitigations are all about
limiting which accounts can use NTLM where.

## What I did

### Dumping LSASS with comsvcs.dll

Rather than bringing a tool, I used one that ships with Windows.
`comsvcs.dll` exports `MiniDump`, callable through `rundll32`:

```
rundll32.exe C:\Windows\System32\comsvcs.dll, MiniDump <lsass-pid> C:\...\out.dmp full
```

A signed Microsoft binary calling a signed Microsoft DLL to produce a memory
dump. Nothing unsigned touches disk, which is the entire appeal, and the reason
this specific command line is one of the most heavily signatured things in
Windows telemetry. It avoids static detection of a tool and walks directly into
behavioural detection of an action.

### Taking the hives

```
reg save HKLM\SAM      C:\...\sam.hiv
reg save HKLM\SYSTEM   C:\...\system.hiv
reg save HKLM\SECURITY C:\...\security.hiv
```

`reg save` is a built-in that needs `SeBackupPrivilege`, which SYSTEM has. Three
files, no tooling.

### Getting them off the host

Both the dump and the hives went out over the C2 channel's `/api/upload`
endpoint from part 4, and the staging directory was cleaned afterwards. Doing
the analysis off-target is deliberate: the parsing tools are the detectable
part, and there is no reason to run them on a machine someone is watching.

### Offline analysis

On the attacker machine, `secretsdump.py` from Impacket parsed the hives:

```
$ secretsdump.py -sam sam.hiv -system system.hiv -security security.hiv LOCAL
[*] Target system bootkey: [REDACTED]
[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)
Administrator:500:aad3b435b51404eeaad3b435b51404ee:[REDACTED]
bob:1001:aad3b435b51404eeaad3b435b51404ee:[REDACTED]
eurosky_adm:1004:aad3b435b51404eeaad3b435b51404ee:[REDACTED]
eurosky_admin:1005:aad3b435b51404eeaad3b435b51404ee:[REDACTED]
[*] Dumping LSA Secrets
[*] dpapi_machinekey: [REDACTED]
[*] dpapi_userkey:    [REDACTED]
```

The bootkey, the NTLM hashes and the DPAPI master keys are redacted here and
nothing from this output is reproduced anywhere in this series. The
`aad3b435b51404eeaad3b435b51404ee` values are left visible on purpose: that is
the LM hash of an empty string, which is what modern Windows stores because LM
hashing is disabled. It carries no secret.

### Pass-the-hash

Authenticating with `eurosky_admin`'s hash required one registry change first:

```powershell
New-ItemProperty -Path HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System `
    -Name LocalAccountTokenFilterPolicy -Value 1 -PropertyType DWORD -Force
```

This is worth explaining, because it is the most interesting detail in the step.

Since Windows Vista, remote logons by *local* accounts get filtered: the
session receives a non-elevated token even when the account is in the local
Administrators group. The effect is that a stolen local administrator credential
gives you a remote session that cannot administer anything. It is a specific
defence against exactly this move — local credential theft, reused across
machines, which is how a single compromised workstation turns into a hundred.

Setting `LocalAccountTokenFilterPolicy` to 1 disables that filtering. So I did
not pass the hash past the mitigation; I switched the mitigation off first,
using the SYSTEM access I already had. Then:

```
$ wmiexec.py -hashes :<nthash> eurosky_admin@<target>
```

which authenticates over NTLM, proves knowledge of the hash, and gives a shell
as `eurosky_admin`.

## Findings

**The lateral movement was a loopback.** Same machine, different local account.
The technique is real and the authentication genuinely succeeded without a
password, but no boundary was crossed. Every claim about moving through a
network in the original plan should be read as untested.

**The pass-the-hash only worked after I weakened the host.** Token filtering
would have given me a useless non-elevated session. I had SYSTEM, so I turned it
off. In an engagement where the credential was stolen from machine A and used
against machine B, machine B's policy would not be mine to change, and the
attack would have failed against a default configuration. That is a significant
asterisk on "lateral movement validated".

**Nothing here was stealthy, and I did not check.** `rundll32 comsvcs.dll
MiniDump` against the LSASS PID is one of the most-alerted command lines in
existence. `reg save HKLM\SAM` is another. I ran both on a machine with Defender
real-time protection already disabled from part 5, with no EDR and no Sysmon,
and I collected no telemetry. I cannot tell you what any of it looked like.

**LSA Protection and Credential Guard were not enabled.** Neither is on by
default on a machine configured as mine was, so neither interfered. Both would
have changed the outcome — see below.

## Detection and defense

**Enable LSA Protection (RunAsPPL).** Running LSASS as a protected process means
a handle with the access rights needed to read its memory cannot be obtained,
even by SYSTEM, without first loading kernel code to strip the protection flag.
That raises the cost of this step from one `rundll32` command to the whole of
part 5.

**Enable Credential Guard.** It moves the secrets out of LSASS entirely, into a
VSM enclave the normal kernel cannot read. Dumping LSASS then yields a process
image with no usable credentials in it.

**Alert on handle opens to LSASS.** Sysmon Event ID 10 (ProcessAccess) filtered
on `lsass.exe` as target, with `GrantedAccess` masks that permit memory reads
(`0x1010`, `0x1410`, `0x1FFFFF`), is the single highest-value credential-theft
detection available on Windows, and it fires regardless of which tool is used.
The `comsvcs.dll` route does not avoid it, because the access has to happen
either way.

**Alert on `reg save` of SAM, SYSTEM or SECURITY**, and on any process opening
those hives for backup. There is no benign reason for a workstation to do this
outside of imaging.

**Deploy LAPS.** The underlying reason local credential theft is dangerous is
reuse: the same local administrator password on every machine in the estate.
LAPS gives every machine a different, rotating local administrator password, so
a hash stolen from one host authenticates nowhere else. It converts this step
from a foothold into a dead end.

**Keep `LocalAccountTokenFilterPolicy` at its default** and alert on writes to
it. If it is 0, as shipped, a stolen local administrator credential cannot be
used for privileged remote access. Changing it is a one-line, high-confidence
detection.

**Monitor NTLM network logons.** Security event 4624 with logon type 3 and
authentication package NTLM, for local accounts, from workstation to
workstation, is the signature of pass-the-hash. 4776 (credential validation)
complements it. In most environments, workstation-to-workstation NTLM with a
local account should be approximately zero, which makes the baseline easy.

**Turn on Defender tamper protection**, so the disabling in part 5 that made all
of this comfortable does not succeed in the first place.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Credential Access | OS Credential Dumping: LSASS Memory | T1003.001 |
| Credential Access | OS Credential Dumping: Security Account Manager | T1003.002 |
| Credential Access | OS Credential Dumping: LSA Secrets | T1003.004 |
| Defense Evasion | System Binary Proxy Execution: Rundll32 | T1218.011 |
| Lateral Movement | Use Alternate Authentication Material: Pass the Hash | T1550.002 |
| Execution | Windows Management Instrumentation | T1047 |
| Defense Evasion | Modify Registry | T1112 |
| Exfiltration | Exfiltration Over C2 Channel | T1041 |

Next: the last tool in the chain, and the design decisions that would let a
responder undo it.
