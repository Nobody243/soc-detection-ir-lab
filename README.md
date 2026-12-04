# SOC, Threat Detection & Incident Response Platform

ITC411 Cyber Security, Project 4: a small working Security Operations Centre built on
[Wazuh](https://wazuh.com). It ingests logs, runs custom detection rules mapped to
MITRE ATT&CK, shows the alerts on a triage dashboard, and supports an end-to-end
incident-response workflow.

> **Simulated case study.** The "Bahria E-8 campus" scenario is fictional. Every log in
> this project is either synthetic (written by the generator in `scripts/`) or produced by
> safe attack-simulation tests inside an isolated lab. No real university network, student
> or staff data is used anywhere.

## Architecture

```
 Windows 11 endpoint                         Ubuntu Server 22.04 VM (host-only network)
┌─────────────────────────────┐             ┌──────────────────────────────────────────┐
│ Sysmon (process, registry)  │             │ Wazuh manager   decode + rules + alerts  │
│ Windows Security log        │──agent────▶ │ Wazuh indexer   alert storage / search   │
│ Synthetic portal log (JSON) │  1514/tcp   │ Wazuh dashboard triage UI on 443/tcp     │
│ Atomic Red Team tests       │             │                                          │
└─────────────────────────────┘             └──────────────────────────────────────────┘
        192.168.56.1                                      192.168.56.101
```

| Component | Choice |
|---|---|
| SIEM | Wazuh 4.14 all-in-one (manager, indexer, dashboard) |
| Server | Ubuntu Server 22.04 VM, 6 GB RAM, 2 vCPU, 50 GB disk, indexer heap capped at 1 GB |
| Network | Host-only network `192.168.56.0/24` between endpoint and server; NAT only for package installs |
| Endpoint telemetry | Wazuh agent, Sysmon with the SwiftOnSecurity configuration, Windows Security log |
| Synthetic telemetry | `scripts/bahria_portal_loggen.py` (portal logins with brute-force bursts) |
| Attack simulation | Atomic Red Team (`Invoke-AtomicRedTeam`) |
| Rule format | Sigma, hand-translated to Wazuh XML |

## Detections

| Wazuh rule | Detects | ATT&CK | Log source | Tested with |
|---|---|---|---|---|
| 100103 | Portal brute force: 10+ failed logins from one address in 60 s | T1110 | Synthetic portal log | Log generator `--attack` |
| 100104 | Successful portal login from an address that just brute-forced | T1110, T1078 | Synthetic portal log | Log generator `--attack --compromise` |
| 100110 | PowerShell started with an encoded (Base64) command | T1059.001 | Sysmon event 1 | Atomic test T1059.001-17 |
| 100111 | New local user account created | T1136.001 | Security event 4720 | Atomic test T1136.001-4 |
| 100112 | Value written to a Run / RunOnce registry key | T1547.001 | Sysmon event 13 | Atomic test T1547.001-1 |

Tuning: rule 100120 downgrades a known false positive of a built-in level-15 rule
(PowerShell's own `__PSScriptPolicyTest_*.ps1` file in `%TEMP%`).

The Wazuh rules are in [`rules/local_rules.xml`](rules/local_rules.xml); the portable Sigma
versions are in [`rules/sigma/`](rules/sigma).

## Repository layout

```
rules/
  local_rules.xml          custom Wazuh rules (deployed to /var/ossec/etc/rules/)
  sigma/                   the same detections in Sigma format
scripts/
  bahria_portal_loggen.py  synthetic portal authentication log generator
  setup-endpoint.ps1       installs Sysmon + Wazuh agent on a Windows endpoint
  remove-endpoint.ps1      removes them again
  build_triage_dashboard.py  creates the triage dashboard through the dashboard API
evidence/
  D1/  SIEM foundation: agent connected, first log source ingesting
  D2/  detections firing, each mapped to an ATT&CK technique
  D3/  triage dashboard
docs/                      project brief and background notes
```

## Reproducing the lab

1. **Server.** Create an Ubuntu Server 22.04 VM with a NAT adapter and a host-only adapter,
   give the host-only interface `192.168.56.101/24`, and install Wazuh with the official
   all-in-one installer (`wazuh-install.sh -a`). Set `-Xms1g` / `-Xmx1g` in
   `/etc/wazuh-indexer/jvm.options` on low-memory hosts.
2. **Rules.** Copy `rules/local_rules.xml` to `/var/ossec/etc/rules/local_rules.xml` and
   restart `wazuh-manager`.
3. **Endpoint.** In an Administrator PowerShell window on the Windows machine:
   ```powershell
   powershell -ExecutionPolicy Bypass -File .\scripts\setup-endpoint.ps1
   ```
4. **Synthetic logs.**
   ```powershell
   python .\scripts\bahria_portal_loggen.py                       # normal traffic with occasional attacks
   python .\scripts\bahria_portal_loggen.py --attack --compromise # one brute-force burst on demand
   ```
5. **Dashboard.** Copy `scripts/build_triage_dashboard.py` to the server and run
   `python3 build_triage_dashboard.py`, then open
   `https://192.168.56.101/app/dashboards#/view/bahria-soc-triage`.

The background notes in `docs/` describe the same design on VirtualBox; the lab here was
built on VMware Workstation, which only changes the names of the virtual networks.

## Rules of engagement

- Synthetic or lab-generated telemetry only.
- Attack simulations run only on the lab endpoint, and each test is followed by its cleanup step.
- The case-study framing is simulated and is labelled as such in alerts, logs and reports.
