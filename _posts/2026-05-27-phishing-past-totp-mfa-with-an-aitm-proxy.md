---
layout: post
title: "Phishing past TOTP MFA with an adversary-in-the-middle proxy"
date: 2026-05-27
description: A six-digit code carries no information about which site it is typed into.
categories: [red-team]
tags: [red-team, phishing, eurosky]
series: eurosky
part: 2
---

> All work described in this series was done in an isolated lab, against
> machines I built and own. EuroSky Aviation is a fictional company. Nothing
> here touched a real organization.

The target was an OpenVPN Access Server web login with time-based one-time
password MFA, the kind you get from Google Authenticator. The goal was to get
in as the user `bob` without ever knowing his authenticator seed.

A six-digit TOTP code proves that the person typing it holds a shared secret,
but it carries no information about which website they are typing it into. So
if I sit between the user and the real login page and pass everything through
in real time, the user authenticates successfully, the real server issues a
session cookie, and that cookie lands in my hands as well as theirs. MFA is
satisfied and I have the session.

* toc
{:toc}

## Context

This is the first step of the EuroSky chain: get a foothold at the perimeter.
In the plan, the captured VPN session would put me on the internal network and
everything after this post would follow from it.

It did not work out that way. The lab never had the Active Directory network
the VPN was supposed to lead into, so the session I captured here was never
used to reach the workstation in part 3; I bridged that gap by assumption. The
capture described below happened, the pivot after it did not.

## Background: why TOTP is phishable

A TOTP code is `HMAC-SHA1(shared_secret, floor(unix_time / 30))`, truncated to
six digits. Two properties matter:

1. **It is derived from time and a secret, and nothing else.** Not the domain
   the user is on, not the TLS certificate, not the IP. A valid code is valid
   anywhere it is replayed within its window.
2. **The user carries it across the gap by hand.** They read it off a phone
   screen and type it into whatever page asked for it.

So the attack does not need to break the crypto. It needs to be the page that
asks.

The classic fake login page fails against MFA: it collects a username and
password, but the attacker then has to use them against the real site, and the
real site asks for a code the attacker does not have. An adversary-in-the-middle
proxy fixes that by not being fake at all. It is a reverse proxy in front of the
genuine site:

```
   victim  ──HTTPS──▶  my proxy  ──HTTPS──▶  real VPN portal
                           │
                           ├─ logs username and password
                           ├─ logs the TOTP code as it goes past
                           └─ keeps the session cookie the portal sets
```

Every page the victim sees is the real page, fetched live and rewritten only
enough to keep the links pointing at my domain. The login flow works. The MFA
challenge works. The user gets logged in, because they really did log in.

And then the thing I actually want arrives: the session cookie. After
authentication, the portal has no further use for the password or the code.
Access is carried by the cookie, and a cookie is a bearer token — whoever holds
it is the session. I replay it into my own browser and I am `bob`, with MFA
already satisfied, without the password mattering any more.

This is why "we have MFA" and "we are safe from phishing" are different
statements.

## What I did

### Finding the field names

Evilginx2 needs to know which form fields to capture. The login form used the
usual `username` and `password` identifiers. The MFA step did not: the input for
the authenticator code was `id="answer"`, which I found by inspecting the page.

![Browser developer tools showing the MFA page's HTML, with the authenticator
code input element selected. Its id attribute is "answer" and its name
attribute is also "answer".](/assets/img/eurosky/answer-field.png)

A `custom` capture block is needed because of that one field name. Evilginx2
does not guess field names, and a one-character mistake means the code is
proxied through correctly but never written to the log.

The two pages I was proxying, for reference:

![The OpenVPN Access Server user login page: a username field, a password
field and a Sign In button.](/assets/img/eurosky/openvpn-login.png)

![The MFA challenge dialog: a single "Enter Authenticator Code" field with
Confirm and Cancel buttons.](/assets/img/eurosky/mfa-prompt.png)

### The phishlet

A phishlet is a YAML description of the site being proxied, and it has four
sections worth understanding:

- `proxy_hosts` maps the lookalike hostname onto the real one, so every request
  the victim makes is fetched from the genuine server and rewritten on the way
  back.
- `credentials` lists the POST parameters to pull out of the stream and log:
  `username`, `password`, and a `custom` entry keyed on the `answer` field for
  the TOTP code.
- `auth_urls` marks the requests that mean authentication has just completed.
- `auth_tokens` names the cookies to keep, in this case the one carrying the
  authenticated VPN session.

Only the last of those is the attack. Everything above it is plumbing.

I registered a lookalike domain for the engagement and have not renewed it. I
am not reproducing the name here, since a domain that was mine during a lab
exercise may belong to anyone now.

### Running it

Bob received a message about an urgent VPN parameter update, followed the link
and logged in through the proxy. From his side nothing looked wrong: the real
portal, the real MFA prompt, a successful login, about thirty seconds.

## Output

The console output, redacted:

```
2026-02-09 13:42:13 [091] WARN: Cannot handshake client vpn.<lookalike>
                                remote error: tls: unknown certificate
[13:42:13] [+++] [0] Username: [{"username":"bob","password":"[REDACTED]"}]
[13:42:13] [+++] [0] Password: [{"username":"bob","password":"[REDACTED]"}]
[13:42:13] [+++] [0] Custom: [answer] = [{"username":"bob","password":"[REDACTED]"}]
[13:42:13] [+++] [0] detected authorization URL - tokens intercepted:
                     /api/auth/login/userpass

[13:42:35] [+++] [0] Username: [{"response":"[REDACTED]","challenge_context":"[REDACTED]","username":"bob"}]
[13:42:35] [+++] [0] Custom: [answer] = [{"response":"[REDACTED]","challenge_context":"[REDACTED]","username":"bob"}]
[13:42:35] [+++] [0] detected authorization URL - tokens intercepted:
                     /api/auth/login/mfaauth
```

Twenty-two seconds between the password POST and the MFA POST — Bob reading a
code off his phone. The session cookies (`openvpn_sess`, `session_id`) came out
with the second one.

The password, the TOTP code and the `challenge_context` value were all captured
in cleartext and are redacted above. The session cookie is not reproduced at
all.

## Findings

**It worked, and the mechanism is unremarkable.** No exploit is involved: the
proxy relays, the user authenticates, the cookie gets copied. Because the
technique depends on nothing specific to this portal, it generalizes to almost
any site whose second factor is a code the user types.

**The TLS certificate was wrong, repeatedly.** Those `Cannot handshake client
... tls: unknown certificate` warnings in the log are not noise. My proxy was
serving a certificate the client did not trust. In my lab I clicked through the
browser warning myself, because I was both the attacker and the victim. A real
target would have been shown a full-page certificate error before seeing any of
this, and a reasonable number of people would stop there. A real campaign would
need a valid certificate for the lookalike domain, which is cheap to obtain and
would also publish the domain to Certificate Transparency logs — see the
defense section. My run skipped that problem rather than solving it.

**I was the only victim.** I sent the phishing message to myself and clicked my
own link. Nothing here measures whether the pretext was convincing, how long a
real user would hesitate, or whether a help desk would have been called. The
social half of a social engineering attack is completely untested.

**No mail or web filtering was in the path.** No secure email gateway, no proxy
category blocking, no browser safe-browsing list that had seen the domain. All
of those exist in real organizations and all of them get a chance at this before
the user does.

**The session was never used.** As noted at the top: the captured cookie did not
carry me into the rest of the chain, because the network it was supposed to open
did not exist.

The technique and the capture are real; the campaign around them was not.

## Detection and defense

Most of the usual MFA advice does not help against this, and one measure
does.

**Use phishing-resistant authentication (FIDO2 / WebAuthn).** This is the fix,
not a mitigation. A WebAuthn credential signs a challenge together with the
origin it is being used on, and the browser decides what the origin is. When the
browser is talking to the lookalike domain, it signs for that domain, and the
real server rejects the assertion. The proxy cannot forward its way around this
because the thing being bound is the domain name itself. Pushed OTP, number
matching and SMS all remain phishable, because in every case a human carries a
value across a gap the protocol cannot see.

**Bind sessions to more than a cookie.** Token binding, device-bound session
credentials, and conditional access policies that check device compliance or
managed-device state all raise the cost of replaying a stolen cookie from the
attacker's own machine. They do not stop the capture; they make the stolen
cookie less useful somewhere else.

**Shorten session lifetimes and re-prompt on sensitive actions.** A cookie with
an eight-hour life is eight hours of access. Re-authentication on privilege
changes limits what a replayed session reaches.

**Watch Certificate Transparency logs for lookalike domains.** Any certificate
issued for a name resembling yours is published. Monitoring CT for typosquats
and keyword variants of the company name gives
warning before the campaign starts, often by days. It is one of the few
detections that fires *before* a user is targeted.

**Alert on impossible travel and new-ASN logins.** A session cookie replayed
from the attacker's infrastructure usually arrives from a different ASN,
geolocation and user-agent than the login that created it, within minutes.
Correlating the authentication event with the subsequent session use catches the
replay even though the authentication itself was legitimate.

**Look for the same session ID at two IPs.** It is the most direct signal of an
AiTM proxy and the easiest to miss, because every individual request is
perfectly valid.

A note on what I did not do: I collected none of this telemetry during the
engagement. I did not run any of these detections against my own traffic, so I
cannot tell you which of them would have fired or how quickly. They are what a
defender should build, from reading, not from my measurement.

## MITRE ATT&CK

| Tactic | Technique | ID |
|---|---|---|
| Resource Development | Acquire Infrastructure: Domains | T1583.001 |
| Initial Access | Phishing: Spearphishing Link | T1566.002 |
| Credential Access | Adversary-in-the-Middle | T1557 |
| Credential Access | Modify Authentication Process: Multi-Factor Authentication | T1556.006 |
| Credential Access | Steal Web Session Cookie | T1539 |
| Defense Evasion | Use Alternate Authentication Material: Web Session Cookie | T1550.004 |
| Initial Access | Valid Accounts | T1078 |

Next in the series: the foothold on the workstation, where a Windows service
asks for a DLL that does not exist.
