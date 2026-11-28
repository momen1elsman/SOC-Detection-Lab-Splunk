# SOC Detection Lab - Splunk

A hands-on SOC lab simulating reconnaissance and SSH brute-force attacks and detecting them using Splunk SIEM.

---

## Overview

This lab demonstrates how a SOC analyst can detect and investigate malicious activity using Splunk SIEM.

The simulated attack chain included:

- Reconnaissance using Nmap
- SSH brute-force attacks using Hydra
- Log collection and monitoring in Splunk
- Detection through SPL queries
- Investigation and evidence analysis

---

## Lab Environment

- Kali Linux
- Nmap
- Hydra
- Splunk SIEM
- Target Machine

---

## Lab Overview

![Lab overview](01-lab-overview.png)

---

## Attack Scenario

The attack environment consisted of:

- Kali Linux (Attacker)
- Victim Machine
- Splunk SIEM

![Attack scenario](02-attack-scenario.png)

---

## Phase 1 - Reconnaissance

The attacker performed host discovery and service enumeration.

![Reconnaissance phase](03-reconnaissance-phase.png)

### Objectives

- Identify active hosts
- Discover open ports
- Detect running services

---

## Phase 2 - SSH Brute Force Attack

Hydra was used to launch multiple authentication attempts against the SSH service.

![Brute-force attack phase](04-bruteforce-phase.png)

### Objectives

- Test credentials
- Simulate unauthorized access attempts
- Generate security events for analysis

---

## Blue Team Detection

Splunk collected logs generated during the attack.

![Detection telemetry](05-detection-telemetry.png)

Detection focused on:

- Port scanning activity
- Failed logons
- Successful authentication following multiple failures

---

## SPL Query – Brute Force Detection

```spl
sourcetype=linux_secure "Failed password" earliest=-10m
| stats count by src_ip, user
| where count > 10
```

![Brute-force detection query](06-bruteforce-query.png)

*This screenshot is from the original lab run and shows the query without a time window. The query above adds `earliest=-10m` to the same detection; the grouping and threshold are unchanged.*

---

## SPL Query – Port Scan Detection

```spl
(sourcetype=ids OR sourcetype=firewall) earliest=-15m
| stats dc(dest_port) as unique_ports by src_ip
| where unique_ports > 15
| sort - unique_ports
```

![Port-scan detection query](07-portscan-query.png)

*This screenshot is from the original lab run and shows `sourcetype=ids OR firewall`, where `firewall` is read as a keyword rather than a sourcetype, and no time window. The query above fixes both, with the same detection logic.*

---

## SPL Query – Successful Login After Multiple Failures

Detects a successful SSH login from the same source IP and user after a burst of failed attempts. This is the highest-severity signal in the lab: it means the brute force worked.

```spl
sourcetype=linux_secure ("Failed password" OR "Accepted password") earliest=-30m
| eval outcome=if(like(_raw, "%Accepted password%"), "success", "failure")
| stats count(eval(outcome="failure")) as failures,
        count(eval(outcome="success")) as successes,
        min(eval(if(outcome="failure", _time, null()))) as first_failure,
        max(eval(if(outcome="success", _time, null()))) as last_success
  by src_ip, user
| where failures > 5 AND successes > 0 AND last_success > first_failure
| convert ctime(first_failure) ctime(last_success)
```

Sigma versions of all three detections, plus an explanation of each fix, are in [SOC-Detection-Lab-Splunk-fixed-detections.md](SOC-Detection-Lab-Splunk-fixed-detections.md).

---

## Attack Chain Summary

![The full attack chain, from reconnaissance to detection](08-attack-chain-summary.png)

The chain end to end: reconnaissance with Nmap, exploitation with Hydra, compromise by a successful login, and detection in Splunk.

---

## Real Evidence – Reconnaissance Activity

Actual screenshot captured during reconnaissance.

![Real reconnaissance evidence](09-real-reconnaissance-evidence.png)

---

## Real Evidence – Splunk Analysis

Actual Splunk screenshots showing event analysis.

![Real Splunk detection screenshots](10-real-splunk-detection.png)

---

## Additional Investigation Evidence

Victim IP verification and event volume analysis.

![Target and detection evidence](11-target-and-detection-evidence.png)

---

## SOC Analyst Perspective

### Indicators Observed

- Port scanning activity
- High connection volume
- Multiple failed SSH logins
- Successful login after repeated failures
- Significant increase in event volume

### Potential Alerts

- Port Scan Alert
- SSH Brute Force Alert
- Suspicious Authentication Alert
- Excessive Failed Login Alert

---

## Skills Demonstrated

- Network Reconnaissance
- Nmap Enumeration
- Hydra Usage
- Splunk SIEM
- Log Analysis
- Security Monitoring
- Threat Detection
- Alert Development
- SOC Investigation

---

## Key Takeaways

- Security monitoring provides visibility across the attack lifecycle.
- Reconnaissance activity can be detected before compromise.
- Failed authentication events are valuable indicators of attack activity.
- SPL queries can be used to rapidly identify malicious behavior.
- Centralized logging enables efficient incident investigation.

---

## Full Report

The complete lab report is available in:

`SOC-Detection-Lab.pdf`

