---
layout: post
title: "Kernel token theft via BYOVD: how _EX_FAST_REF works"
date: 2026-05-30
description: Swapping one 64-bit field to become SYSTEM, and the three protections I had to switch off first.
categories: [windows-security]
tags: [red-team, windows-internals, privilege-escalation, eurosky]
series: eurosky
part: 5
draft: true
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

Every process on Windows carries a pointer to an access token: the object that
says who the process is and what it may do. Every security check in the system
reads it. Change the pointer, and the process is somebody else.

That is the whole technique. A process running as `bob` can be made to run as
`NT AUTHORITY\SYSTEM` by copying one 64-bit field out of the SYSTEM process's
`_EPROCESS` structure into its own. No exploit of the token, no privilege
escalation API, no injection. One write to kernel memory.

Getting the ability to perform that write is the hard part, and it is where this
post gets uncomfortable, because I had to turn off three protections to do it.

* toc
{:toc}

## Context

Part 3 made `bob` a local administrator. Part 4 put the machine on a C2 channel.
Administrator rights allow loading a driver, and that is exactly what this step
needs. The result is a shell running as SYSTEM, which parts 6 and 7 depend on.

## Background

### The token field

Each process has a kernel-mode `_EPROCESS` structure, and in it a `Token` field.
Conceptually it is a pointer to an access token object. Actually it is an
`_EX_FAST_REF`:

```c
#define MAX_FAST_REFS 0xF   // lower 4 bits on x64

typedef struct _EX_FAST_REF {
    union {
        PVOID     Object;
        ULONG_PTR RefCnt : 4;
        ULONG_PTR Value;
    };
} EX_FAST_REF, *PEX_FAST_REF;
```

One 64-bit value doing two jobs. Kernel objects are 16-byte aligned, so the low
four bits of any valid object pointer are always zero and would otherwise be
wasted. Windows stores a small reference count there instead, up to 15 cached
references.

![The 64-bit EX_FAST_REF value: the upper 60 bits hold the 16-byte-aligned
token pointer, the lower 4 bits hold a cached reference count. Below, the token
field of the SYSTEM process being copied into the token field of cmd.exe by an
atomic exchange, with the displaced token
dereferenced.](/assets/img/eurosky/ex-fast-ref.svg)

The reason is performance. The kernel checks tokens constantly, and taking a
real reference on an object means interlocked operations on the object header
and possibly a lock. By keeping a few references cached inline, a hot-path
reader can grab one by decrementing those four bits and get on with it. To
recover the actual pointer, mask them off:

```c
PVOID token = (PVOID)((ULONG_PTR)fastRef & ~MAX_FAST_REFS);
```

### Why the swap must be atomic

Naively you would mask off the count, write the SYSTEM token's pointer into the
target, and be done. That corrupts the field, because you have written a pointer
with a zero reference count into a slot another CPU may be reading from at that
instant, and you have thrown away the count the old value carried.

The driver instead copies the *entire* 64-bit value, pointer and count together,
in one instruction:

```c
PVOID sysFastRef = *(PVOID*)((PUCHAR)PsInitialSystemProcess + g_TokenOffset);
PVOID oldRef     = InterlockedExchangePointer(tgtSlot, sysFastRef);
```

`InterlockedExchangePointer` is a single atomic exchange. No other CPU can
observe a half-written field. The target inherits the SYSTEM token together with
a valid cached reference state, and the old value comes back so it can be
released properly with `ObfDereferenceObject`. Skip that release and you leak a
token; get the reference counting wrong in the other direction and you get a
double free, which on a kernel object means a bugcheck under load rather than
immediately — the worst kind of bug to debug.

### Finding the offset

`Token` sits at a different offset in `_EPROCESS` on different Windows builds.
Hardcoding it is how you blue-screen a machine you have only one of.

The driver finds it at runtime instead. `PsInitialSystemProcess` is an exported
kernel variable pointing at the SYSTEM process's `_EPROCESS`. Its token is also
retrievable through the documented `PsReferencePrimaryToken`. So: ask the
documented API what the answer is, then scan the structure from offset `0x100`
to `0x900`, masking each candidate with `& ~MAX_FAST_REFS` and checking it is
readable with `MmIsAddressValid`, until a candidate matches. That offset is then
correct for every process on this running kernel.

### Why PatchGuard does not object

Kernel Patch Protection periodically verifies that critical kernel structures
and code have not been modified, and bugchecks the machine if they have. It does
not watch this.

The reason is that the token field is *supposed* to change. Tokens are
duplicated, impersonated, swapped and released constantly during normal
operation; a per-process field with that much legitimate churn cannot be
checksummed. PatchGuard protects things that should be static: the system
service dispatch table, code sections, the IDT, `PsLoadedModuleList` structure
integrity. A mutable per-process pointer is not in that category. This is not a
gap in PatchGuard. PatchGuard was never an anti-privilege-escalation mechanism.

## What I did

### Getting code into the kernel

Loading an unsigned driver on 64-bit Windows is not possible through the normal
service path: Driver Signature Enforcement rejects it. The BYOVD answer is not
to defeat that check but to sidestep it. You load a driver that *is* properly
signed, and that happens to contain a flaw exposing arbitrary kernel read and
write to user mode. Then you use that primitive to allocate kernel memory and
copy your own unsigned driver image into it by hand, relocations and imports
included, then jump to its entry point.

`kdmapper` is the well-known open-source tool that does this with Intel's
`iqvw64e.sys`. I used it.

I want to correct something my report said here. It claimed I was "deactivating
static Driver Signature Enforcement". That is wrong, and it is wrong in an
important way. DSE was never disabled. The signed vulnerable driver loads
*because* it is signed and DSE is satisfied; my driver never goes through the
image loader at all, so DSE never has an opinion about it. What I actually
disabled was something different, and worse:

```
reg add "HKLM\SYSTEM\CurrentControlSet\Control\CI\Config" \
    /v VulnerableDriverBlockListEnable /t REG_DWORD /d 0 /f
bcdedit /set hypervisorlaunchtype off
Set-MpPreference -DisableRealtimeMonitoring $true
```

Line by line: the first turns off Microsoft's vulnerable driver blocklist, which
is exactly the mechanism that exists to stop `iqvw64e.sys` from loading. The
second turns off the hypervisor, which disables HVCI (memory integrity), whose
job is to prevent unsigned code from executing in kernel mode at all. The
third turns off Defender's real-time scanning, because `kdmapper.exe` is
detected by name.

So the honest version of this step is: **I disabled the three controls designed
to prevent it, and then it worked.** That is a meaningful result only in the
sense that it shows what those three controls are worth.

### Loading and swapping

The driver and `kdmapper` were pulled from the C2 server into `C:\Users\Public\`
and run. The driver then:

1. Reads `PsInitialSystemProcess` and brute-forces the `Token` offset as above.
2. Enumerates processes with `ZwQuerySystemInformation(SystemProcessInformation)`,
   walking the `SYSTEM_PROCESS_INFORMATION` chain by `NextEntryOffset` and
   comparing `ImageName` with `RtlCompareUnicodeString` to find `cmd.exe` or
   `explorer.exe`.
3. Resolves that PID to an `_EPROCESS` with `PsLookupProcessByProcessId`.
4. Performs the atomic exchange, and dereferences the displaced token.

Memory accesses are wrapped in `__try`/`__except`, which does not make the
technique safe but does turn some classes of mistake into a failed attempt
rather than a bugcheck.

### What the driver deliberately does not do

- It creates no `DEVICE_OBJECT` and no symbolic link. There is nothing for
  WinObj or a driver enumeration tool to list.
- It registers no kernel callbacks: no `PsSetCreateProcessNotifyRoutine`, no
  `ObRegisterCallbacks`.
- It calls no documented token or privilege API, so ETW-TI sees no
  `NtAdjustPrivilegesToken` or `ZwSetInformationProcess`.
- It creates no process and injects into no thread.

My report called this "reflective unloading": `DriverEntry` returns
`STATUS_UNSUCCESSFUL` after the swap, which supposedly makes the Windows image
loader free the driver's pages and scrub it from `PsLoadedModuleList`. That
description is wrong twice over. A manually mapped driver never entered
`PsLoadedModuleList` in the first place, and it never went through the image
loader, so neither of them has anything to scrub. What actually happens is
simpler: `kdmapper` checks the return value of the entry point it called, and on
failure frees the kernel memory it allocated. The cleanup is done by the mapper,
in user mode, not by Windows. The effect is similar, with no driver image left
resident, but the mechanism matters if you are trying to detect it, because the
thing to watch is the mapper's allocation behaviour, not the loader's.

The token change persists in the target process regardless, because it is just a
value in that process's `_EPROCESS`.

## Output

```
C:\> whoami
eurosky\bob

[kdmapper] mapped driver

C:\> whoami
nt authority\system
```

Same `cmd.exe`, same PID. Only the token pointer changed.

## Findings

**It only worked with the defences off.** Blocklist disabled, HVCI disabled,
Defender real-time protection disabled. On a current Windows 11 install with
default settings and memory integrity on, this chain does not run. HVCI alone
stops it: with memory integrity enabled, the kernel will not execute pages that
were not validated, and manually mapped code is by definition not validated.

**It depends on someone else's tool.** `kdmapper` is public, well known, and its
allocation and mapping behaviour is specifically modelled by EDR vendors. The
interesting half of this project — the token swap, the offset discovery, the
reference handling — is mine. The half that gets code into the kernel is
downloaded, and it is the half that would get caught first.

**Administrator was required, which makes this less than it sounds.** All three
of those protections need administrative rights to disable, and loading any
driver needs administrative rights. Token theft is not a way *into* the kernel;
it is what you do once you are already privileged enough to get there. The
boundary that actually mattered was crossed back in part 3, by a file copy.

**Nothing was measured, again.** No EDR, no driver-load telemetry collection, no
attempt to see what Event ID 6 or ETW-TI would have shown. The list of things
the driver avoids doing is a design intent derived from reading about EDR
telemetry sources, not a result from testing against one.

## Detection and defense

**Turn on HVCI / memory integrity.** This is the control that makes the
technique structurally impossible rather than merely difficult. It is on by
default on most new hardware and frequently turned off for compatibility.

**Enable the Microsoft vulnerable driver blocklist and monitor changes to it.**
It is on by default on current builds. The registry writes to
`HKLM\SYSTEM\CurrentControlSet\Control\CI\Config` and `...\CI\Policy` that
disable it are a short, high-fidelity detection, as is `bcdedit /set
hypervisorlaunchtype off`. Any of those three on a managed workstation is an
incident by itself, regardless of what follows.

**Collect driver load events.** Sysmon Event ID 6 records image loads into the
kernel with hash and signature status. `iqvw64e.sys` appearing on a machine that
has no Intel network diagnostic tooling is the signal. Kernel-mode code
integrity events in `Microsoft-Windows-CodeIntegrity/Operational` cover the
same ground.

**Watch for the mapper, not just the driver.** Since the unsigned payload never
registers with the loader, the observable artifact is the loading process: a
new executable in `C:\Users\Public\` opening a handle to a freshly installed
driver service and issuing device I/O control. Correlating service creation
(Security 7045) with a short-lived process and immediate service deletion
catches the pattern even if the driver file name changes.

**Protect Defender's settings.** `Set-MpPreference -DisableRealtimeMonitoring`
succeeding at all means tamper protection was off. Turning tamper protection on
and alerting on attempts to change Defender policy removes a prerequisite of
this chain.

**Do not rely on PatchGuard for this.** As above: it does not watch token
fields, and it was never meant to.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Privilege Escalation | Exploitation for Privilege Escalation | T1068 |
| Privilege Escalation | Access Token Manipulation | T1134 |
| Defense Evasion | Impair Defenses: Disable or Modify Tools | T1562.001 |
| Defense Evasion | Subvert Trust Controls: Code Signing Policy Modification | T1553.006 |
| Persistence / Privilege Escalation | Boot or Logon Autostart Execution: Kernel Modules and Extensions | T1547.006 |
| Defense Evasion | Rootkit | T1014 |

Next: with SYSTEM in hand, taking the credentials out of memory and off disk.
