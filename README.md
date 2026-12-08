# Active Directory Home Lab: Password Spray Attack and Detection

## TL;DR

Built an Active Directory lab from scratch, attacked it with a dictionary attack and a password spray, then detected the spray in Splunk using Windows Security logs. **3 of 5 accounts fell to a single seasonal password**, which shows why identity controls like banned password lists, smart lockout and MFA matter more than complexity rules alone.

## Overview

I built a small Active Directory environment from scratch to practice offensive and defensive security techniques in a controlled setting. This writeup covers reconnaissance, credential attacks against a live Domain Controller, and detection of those attacks in Splunk.

## Environment

- **Domain Controller:** Windows Server 2022 (Standard Evaluation), running Active Directory Domain Services, promoted as the root of a new forest, domain soclab.local
- **Attacker machine:** Kali Linux (ARM64), running in a separate virtual machine on a second physical host
- **Network:** Both machines bridged onto the same local network so the attacker box could reach the DC directly, simulating an internal network position
- **Hypervisors:** Oracle VirtualBox (Windows host) and UTM (Apple Silicon Mac host)

## Objective

Simulate an attacker who has gained a foothold on an internal network and is attempting initial access into Active Directory through weak credential attacks, then document the findings the way a real engagement report would.

## Phase 1: Reconnaissance

Ran an Nmap service scan against the Domain Controller to identify exposed services and confirm the target was a live AD environment.

```
nmap -sV 192.168.1.50
```

<img width="1568" height="779" alt="SOCLAB_1" src="https://github.com/user-attachments/assets/80ed55f2-ce54-4387-9dbd-3f6335ceff19" />

**Findings:**

| Port | Service | Detail |
| --- | --- | --- |
| 53 | DNS | Simple DNS Plus |
| 88 | Kerberos | Microsoft Windows Kerberos |
| 135 | MSRPC | Microsoft Windows RPC |
| 139/445 | SMB | Microsoft Windows netbios-ssn / microsoft-ds |
| 389/636/3268/3269 | LDAP | Active Directory LDAP, Domain: soclab.local |
| 464 | kpasswd | Kerberos password change |
| 5985 | WinRM | Microsoft HTTPAPI httpd |

This confirmed the target was a Windows Server 2022 Domain Controller for soclab.local, with the full standard AD service set exposed on the network, exactly what an attacker who landed inside the internal network would see.

## Phase 2: Credential Attacks

### Dictionary attack against a single account

Using NetExec (the active successor to CrackMapExec), I ran a small wordlist against a known test account (sdavids) over SMB to simulate an attacker guessing at a weak password.

```
nxc smb 192.168.1.50 -u sdavids -p passwords.txt
```

<img width="1568" height="121" alt="SOCLAB_2" src="https://github.com/user-attachments/assets/5164abf1-a3e9-4ed8-ab4b-8307b41186dc" />

**Result:**

```
[-] soclab.local\sdavids:Password123 STATUS_LOGON_FAILURE
[-] soclab.local\sdavids:Welcome1 STATUS_LOGON_FAILURE
[-] soclab.local\sdavids:Summer2026! STATUS_LOGON_FAILURE
[+] soclab.local\sdavids:Abc12345
```

The account was compromised on the fourth attempt. This technique (T1110.001, Password Guessing) targets one account with multiple password attempts, and it's the pattern most account lockout policies are designed to catch.

### Password spray across multiple accounts

To demonstrate the technique lockout policies often miss, I ran a true password spray: one password tried against many usernames, instead of many passwords against one username. This mirrors real attacker behavior, since spraying a single common password stays under per account lockout thresholds.

```
nxc smb 192.168.1.50 -u users.txt -p 'Fall2026!' --continue-on-success
```

<img width="1568" height="268" alt="SOCLAB_3" src="https://github.com/user-attachments/assets/bfbd8ae8-d730-4387-87cd-71416cdac0e5" />

**Result:**

```
[+] soclab.local\fdavids:Fall2026!
[+] soclab.local\kjones:Fall2026!
[-] soclab.local\mdavids:Fall2026! STATUS_LOGON_FAILURE
[+] soclab.local\sdavids:Fall2026!
[-] soclab.local\ydavids:Fall2026! STATUS_LOGON_FAILURE
```

Three of five test accounts (60%) shared the same seasonal password pattern and were compromised in a single pass. This maps to MITRE ATT&CK technique T1110.003 (Password Spraying).

## Phase 3: Detection

To close the loop, I installed Splunk Free directly on the Domain Controller, configured it to ingest the Windows Security event log, and went hunting for the spray I had just run.

<img width="1031" height="737" alt="SOCLAB_4" src="https://github.com/user-attachments/assets/46641d20-390e-4209-96cf-d532c115da3f" />

```
index=main (EventCode=4625 OR EventCode=4624) (Account_Name=fdavids OR Account_Name=kjones OR Account_Name=sdavids OR Account_Name=mdavids OR Account_Name=ydavids)
```

**Result:** 8 matching events clustered within about one minute (5:15:33 PM to 5:16:29 PM) across all five target accounts. The events were a mix of Event ID 4625 (failed logon: mdavids, ydavids) and 4624 (successful logon: fdavids, kjones, sdavids).

### Why this is detectable as a spray

Ordinary failed logons, like a user mistyping their own password, usually involve a single account and are isolated in time. This was the opposite pattern: multiple distinct accounts authenticated against in a tight one minute window, with the same behavior signature.

### Detection summary

| Field | Detail |
| --- | --- |
| Detection method | Windows Security Event Log review via Splunk |
| Event IDs | 4624 (successful logon), 4625 (failed logon) |
| Indicator | 5 distinct accounts targeted within about 1 minute; 60% success rate |
| MITRE ATT&CK | T1110.003 (Password Spraying) |
| Recommended detection rule | Alert when 3+ distinct accounts show authentication attempts (success or failure) from the same source within a 5 minute window |

## Why this matters

Both results point to the same underlying problem: predictable, human chosen passwords. The dictionary attack worked because one account used a simple pattern. The spray worked at a higher rate because multiple users independently chose passwords following the same convention (season plus year), which is extremely common in organizations without a banned password list.

This is an identity problem as much as a detection problem. Strong identity controls would have stopped the attack before it ever needed to be detected.

## Remediation recommendations

- Enforce a minimum password policy through Group Policy, prioritizing length over complexity
- Deploy a banned password list, such as **Microsoft Entra ID Password Protection** (which also works for on prem AD), to block predictable patterns like season plus year
- Tune account lockout thresholds and use **smart lockout** to catch spraying behavior, not just repeated single account attempts
- Require **MFA** for all accounts, starting with privileged accounts, so a guessed password alone isn't enough

## Lessons learned

- Account lockout alone doesn't stop a spray, because each account only sees one failed attempt.
- Searching by known usernames works in a lab, but in a real environment you don't know which accounts were targeted. Detection has to look for the pattern (many accounts, one source, short window), not specific names.

## Next steps

- Build a pattern based Splunk alert that groups failed and successful logons by source address and counts distinct accounts, instead of searching for known usernames
- Recreate the attack against a hybrid setup with Entra ID and test Entra ID Password Protection and smart lockout against the same spray

## Tools used

Oracle VirtualBox, UTM, Windows Server 2022, Kali Linux, Nmap, NetExec, Splunk Free

## Skills demonstrated

Active Directory deployment and configuration, network reconnaissance, credential attack techniques (dictionary attack and password spraying), Windows Security log analysis, detection engineering in Splunk, MITRE ATT&CK mapping, identity focused remediation, security documentation
