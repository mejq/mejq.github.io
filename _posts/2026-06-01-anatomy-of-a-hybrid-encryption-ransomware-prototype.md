---
layout: post
title: "Anatomy of a hybrid-encryption ransomware prototype"
date: 2026-06-01
description: The crypto is sound and the design is not. One key in memory undoes the whole thing.
categories: [malware-analysis]
tags: [red-team, malware-analysis, eurosky]
series: eurosky
part: 7
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

The last tool in the chain encrypts files. It uses AES-256 for the data and
RSA-4096 to protect the AES key, which is the standard construction and the
correct one: symmetric crypto is fast enough for bulk data, asymmetric crypto
means the key needed to decrypt never exists on the victim's machine in a form
they can use.

The primitives are fine; the design around them is not, and the design is what
this post is about. At least three decisions in it would let an incident
responder recover the files, and I made all three.

This post describes mechanisms and shows short excerpts, with no working code,
no ransom note text and nothing you could assemble into a payload.

* toc
{:toc}

## Context

Everything before this was about reaching a position where this could run:
foothold, administrator, SYSTEM, credentials, defences off. In a real intrusion
the impact stage is the only part the victim ever sees.

Before encryption, a collection step walked Desktop and Documents for `*.txt`,
`*.pdf` and `*.doc*`, staged the matches in one directory, zipped them, and
posted the archive out over the C2 channel from part 4. Then the staging
directory was deleted. Mechanically that is a file search and an HTTPS POST in
the usual double-extortion shape, so the rest of the post stays on the
encryption.

## Background: hybrid encryption

Public-key crypto cannot encrypt bulk data. RSA-4096 with OAEP padding can
carry a few hundred bytes per operation and is thousands of times slower than
AES. Symmetric crypto can, but then the key has to exist somewhere, and if it
exists on the victim's machine the victim can find it.

Hybrid encryption resolves this:

1. Generate a random symmetric key on the victim's machine.
2. Encrypt the files with it, fast.
3. Encrypt *the key* with an RSA public key embedded in the payload.
4. Destroy the plaintext key.

The attacker keeps the matching private key. The victim ends up with ciphertext
and an encrypted key blob, and no way to open either.

### The file format

Each output file is written next to the original with `.aes` appended, in three
parts:

![An encrypted file: a 512-byte RSA-4096 key envelope, then a 16-byte
initialisation vector, then the AES-256-CBC ciphertext, PKCS#7
padded.](/assets/img/eurosky/aes-format.svg)

512 bytes is the output size of an RSA-4096 operation. 16 bytes is one AES
block, the IV required by CBC mode. The rest is the file. Self-contained: a
decryptor needs only the private key and the file itself.

Once a file is written, the original is unlinked with `DeleteFileW`.

## Anti-analysis, and what it is actually worth

### API hashing

The payload does not import the Windows functions it uses by name. Instead, each
name is reduced to a 32-bit MurmurHash3 value at build time, and at runtime the
payload walks the export table of the loaded DLLs (`kernel32`, `advapi32`,
`shell32`, `shlwapi`, `ole32`), hashing each exported name until it finds a
match, then wraps the resulting address in a callable prototype.

```python
# shape of the lookup, not the implementation
TARGETS = {
    0x...: "DeleteFileW",
    0x...: "FindFirstFileW",
    0x...: "CryptGenRandom",
}

def resolve_api(dll, want_hash):
    for name, addr in exports_of(dll):
        if murmur3_32(name) == want_hash:
            return wrap(addr)
```

A static analyst looking at the binary therefore sees neither `DeleteFileW` nor
any string containing it, because the resolution happens at runtime against a
number.

My report described this as "complete stripping of static Import Address Table
indicators". That claim is too strong, and specifically it is too strong because
of what the payload is written in: Python, packaged with PyInstaller.
The bundled CPython interpreter has its own perfectly ordinary import table, the
`ctypes` and `cryptography` modules are present with their own imports, and the
loader's behaviour is unmistakeable. What API hashing hides is the *payload
code's* references to a specific set of functions. It hides nothing about the
interpreter carrying it, and a packaged Python binary is, if anything, more
conspicuous than a small C one.

My report also claimed MurmurHash3 patterns are "heavily signatured and flagged
by EDR engines". I have no source for that and did not test it. The defensible
version: MurmurHash3's constants, `0xcc9e2d51` and `0x1b873593`, are fixed,
well known, and trivially matched by a YARA rule. If the goal is to avoid
static matching, that argues for a custom mixing function. But "an analyst can
write a one-line rule for it" and "every EDR already flags it" are different
claims, and only the first one is mine to make.

### Traversal through raw Win32

Directory walking uses `FindFirstFileW` / `FindNextFileW` directly, reading the
`WIN32_FIND_DATA` structure by hand, rather than `os.walk`. It skips `.` and
`..`, skips directories by checking `dwFileAttributes & 0x10`, and skips files
already ending in `.aes` so a second run does not double-encrypt.

### String obfuscation

The ransom note is not in the binary as text. It is stored as two obfuscated
arrays and reconstructed in memory with a rolling XOR before being written out.
This defeats a `strings` pass and nothing else, since the note is plaintext on
disk the moment it is dropped. A ransom note was dropped on the desktop. Its contents
are not reproduced here.

### Keeping the process alive

After encrypting, the payload creates a hidden Tkinter window and enters its
event loop, which prevents the process from exiting. The stated reason was to
keep the process from terminating early. The practical effect is a long-lived
process with no visible window, which is itself an anomaly.

## The randomness, corrected

The IV for each file comes from `CryptGenRandom`, reached through
`CryptAcquireContextW` with `PROV_RSA_FULL` and `CRYPT_VERIFYCONTEXT`.

My report called this "hardware-backed random number generation", which it is
not. `CryptGenRandom` is the operating system's cryptographically secure
pseudo-random generator. Windows seeds its entropy pool from many sources,
which on modern hardware include `RDRAND`, but the API makes no guarantee about
hardware backing and nothing in this code requests or verifies one. The accurate
statement is: the IVs come from the OS CSPRNG, which is the right choice. The
32-byte AES key comes from Python's `secrets.token_bytes(32)`, which is also the
OS CSPRNG by a different route.

Calling it hardware-backed was both wrong and unnecessary.

## Design weaknesses

Three of them matter, in order of severity.

### One symmetric key for the entire run

A single 32-byte `file_key` is generated at startup and used for every file the
payload touches. RSA encrypts it into every file's header, so every header is
the same 512 bytes.

The consequence: that key exists in the process's memory, in cleartext, from
the moment it is generated until the process exits, and the process is
deliberately kept alive by the Tkinter loop described above. An incident
responder who takes a memory image of the running process recovers one 32-byte
value and decrypts **everything**, because every file was encrypted with it.

The fix is per-file keys: a new random key per file, each wrapped separately
with the same RSA public key. The format already supports it, since the envelope
is per file. Recovering one key from memory would then cost the attacker one file.

So the layer that exists to protect the symmetric key against memory forensics
is undone by keeping one symmetric key alive for the whole run, inside a
process engineered not to exit.

### The scope is three folders

Targets are resolved with `SHGetKnownFolderPath` for exactly `FOLDERID_Desktop`,
`FOLDERID_Documents` and `FOLDERID_Downloads`. Nothing else is touched: no other
drives, no network shares, no application data, no profiles other than the one
running.

For a research prototype this is a deliberate safety limit and I am glad it is
there. Measured as impact, though, "critical aviation operations were
disrupted" describes three folders on one workstation.

### Everything is hardcoded

The RSA public key is embedded in the payload. There is no key exchange with the
C2 server. That was a deliberate choice, since no network dependency means
nothing for an NDR product to see at encryption time, but it also means every build
shares one key pair, every sample found anywhere identifies the operation, and
there is no per-victim key management at all.

One correction on performance: my report described the encryption loop as
operating over a "multi-threaded 128 KB buffer". The buffer size is correct,
but nothing in the payload creates a thread for encryption, so the loop runs
sequentially and I have dropped the word.

Finally: the crypto is strong, but the claim that this makes decryption
"mathematically impossible" is the kind of sentence that should not survive
editing. AES-256 and RSA-4096 are not going to be broken by brute force. The
files are recoverable anyway, by taking the key out of memory, because the
design puts it there and leaves it.

## Detection and defense

**Behavioural rules beat static ones here.** The sequence `FindFirstFileW` →
open → read → write a high-entropy file → `DeleteFileW` the original, repeated
across a directory tree in seconds, is the function of the program and so
cannot be obfuscated away. Rate-based rules on
file modification and deletion per process per minute catch it independently of
what the binary looks like.

**Watch for a new extension appearing en masse.** Hundreds of `.aes` files
created in minutes by one process, with matching originals deleted.

**Controlled Folder Access.** Windows Defender's protection on exactly the
folders this targets (Desktop, Documents, Downloads) blocks untrusted
processes from modifying them. This payload picks the three directories that
feature is designed to protect.

**Entropy and header scanning at rest.** Every encrypted file starts with a
512-byte high-entropy block. A file whose first 512 bytes are indistinguishable
from random, followed by 16 more and then more random data, has a recognisable
shape, and a backup or DLP system scanning for it will find encrypted files
faster than a user will report them.

**Capture memory before shutting the process down.** The point of the first
weakness above, read from the other side: if the process is still running, the
AES key is still in it. Acquiring a process memory image before killing it or
rebooting is the difference between recovering every file and recovering none.
The advice is general to ransomware response, and this sample is a clear case
for it.

**Offline, versioned backups.** The payload has no shadow-copy deletion and no
network share traversal, but a real one would. Backups that an administrator on
the host cannot reach are the only reliable answer to the impact stage, and they
make every clever thing in this post irrelevant.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Collection | Data from Local System | T1005 |
| Collection | Archive Collected Data: Archive via Utility | T1560.001 |
| Exfiltration | Exfiltration Over C2 Channel | T1041 |
| Defense Evasion | Obfuscated Files or Information | T1027 |
| Defense Evasion | Deobfuscate/Decode Files or Information | T1140 |
| Discovery | File and Directory Discovery | T1083 |
| Persistence | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | T1547.001 |
| Defense Evasion | Masquerading: Match Legitimate Name or Location | T1036.005 |
| Impact | Data Encrypted for Impact | T1486 |
| Impact | Data Destruction | T1485 |

Next, and last: what the seven months actually taught me.
