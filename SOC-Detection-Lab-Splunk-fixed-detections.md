# SOC Detection Lab - Splunk: Fixed and New Detection Content

Corrected SPL for the two existing detections, the missing "success after failures" query the README promises, and Sigma versions of all three. Sourcetypes and fields match the lab as documented in the README: `linux_secure` for SSH auth logs, `ids` and `firewall` for network telemetry, with `src_ip`, `user`, and `dest_port` fields.

---

## 1. Fixed Port-Scan SPL

> اتصلحت الكويري بتاعة الـ port scan: "firewall" كانت بتتقري كلمة مش sourcetype، وضفت time window.

**The bug:** `sourcetype=ids OR firewall` is parsed as `(sourcetype=ids) OR (full-text keyword "firewall")`. Splunk treats `firewall` as a bare search term, not a sourcetype, so the query either misses firewall events entirely or returns unrelated events that happen to contain the word. The original also had no time window, so it counted unique ports over all time and would flag any host that slowly touched 16 ports across weeks.

```spl
(sourcetype=ids OR sourcetype=firewall) earliest=-15m
| stats dc(dest_port) as unique_ports by src_ip
| where unique_ports > 15
| sort - unique_ports
```

Notes:

- The parentheses plus explicit `sourcetype=` on both sides fix the precedence bug.
- `earliest=-15m` scopes detection to a 15-minute window. A real port scan hits many ports fast; tuning the window matters more than the threshold. Adjust to the lab's attack pace, and prefer setting the time range in the Splunk time picker for scheduled alerts.
- `dc(dest_port)` keeps the original distinct-port-count logic.

---

## 2. Fixed Brute-Force SPL

> كويري الـ brute force ضفتلها time window عشان كانت بتحسب على كل الوقت.

**The bug:** the original counted failures over all indexed time. A legitimate user mistyping a password twice a month would eventually cross the threshold of 10 and trigger a false alert.

```spl
sourcetype=linux_secure "Failed password" earliest=-10m
| stats count as failed_attempts by src_ip, user
| where failed_attempts > 10
| sort - failed_attempts
```

Notes:

- `earliest=-10m` limits the count to a 10-minute window, matching how Hydra actually behaves: many attempts in seconds or minutes.
- The `stats ... by src_ip, user` grouping is unchanged, so one noisy IP hitting many accounts still shows up per account.
- For a scheduled alert, set the schedule to run every 10 minutes over the same window and drop the inline `earliest` so the time picker controls it.

---

## 3. New: Successful Login After Many Failures

> الكويري الناقصة اللي الـ README بيتكلم عنها: نجاح في تسجيل الدخول بعد محاولات فاشلة كتير، وهي أخطر إشارة لأنها معناها إن الـ brute force نجح.

The README lists "Successful authentication following multiple failures" as a detection goal, but no query implements it. This is the highest-severity signal in the lab: it means the brute force worked.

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

**Approach, in two lines:** classify each auth event as failure or success with `eval`, then aggregate per `src_ip` + `user` and keep only pairs where a success timestamp falls after the failure burst started. A `transaction src_ip user startswith="Failed password" endswith="Accepted password"` variant also works but is slower and less precise than the `stats` version above.

Notes:

- Threshold of 5 failures is deliberately lower than the brute-force query's 10, because this alert only fires when a success actually followed, which is rare and serious.
- Linux auth logs record successful SSH logins as `Accepted password for <user> from <src_ip>` in the same `linux_secure` sourcetype, so both sides of the pattern come from one source.

---

## 4. Sigma Rules

> تلات قواعد Sigma جاهزة، واحدة لكل detection، مربوطة بتكنيكات MITRE ATT&CK الصح.

These use Sigma v2 syntax. Threshold-based conditions (`count() by ...`) require a backend/pipeline that supports Sigma aggregation expressions (e.g., pySigma with the Splunk backend); otherwise apply the threshold in the SIEM alert config and keep `condition: selection`.

### 4.1 SSH Brute Force (T1110)

```yaml
title: SSH Brute Force Attempt
id: 350e3f90-f0f6-4893-90c3-c6145b809c51
status: experimental
description: Detects a burst of failed SSH password attempts from a single source IP against a user account, consistent with password guessing or brute-force tools such as Hydra.
author: Moamen Mohamed
date: 2026-11-28
logsource:
    product: linux
    service: auth
detection:
    selection:
        Message|contains: 'Failed password'
    condition: selection | count() by SourceIp, User > 10
falsepositives:
    - Users repeatedly mistyping their password
    - Misconfigured scripts or cron jobs with stale credentials
level: high
tags:
    - attack.credential_access
    - attack.t1110
```

### 4.2 Network Port Scan (T1046)

```yaml
title: Network Port Scan from Single Source
id: 12949399-4525-40b8-be9f-d0384c6abe17
status: experimental
description: Detects a single source IP contacting many distinct destination ports within a short window, consistent with reconnaissance activity such as an Nmap service scan.
author: Moamen Mohamed
date: 2026-11-28
logsource:
    category: firewall
detection:
    selection:
        DestPort: '*'
    condition: selection | count(DestPort) by SourceIp > 15
    timeframe: 15m
falsepositives:
    - Vulnerability scanners and legitimate network discovery tools
    - Load balancers or monitoring systems probing services
level: medium
tags:
    - attack.discovery
    - attack.t1046
```

Note: external scanning against this host from the internet maps to T1595 (Active Scanning); T1046 (Network Service Discovery) applies when the scanner is already inside the network, which is the case in this lab layout. Keep both in mind when porting the rule to a different environment.

### 4.3 Successful Login Following Repeated Failures (T1078)

```yaml
title: SSH Login Success After Repeated Failures
id: 7dbad3ff-4df0-4c4e-940c-1c26bcf35616
status: experimental
description: Detects a successful SSH authentication from a source IP and user combination that recently produced multiple failed attempts, indicating a brute-force attack that succeeded and a potentially compromised account.
author: Moamen Mohamed
date: 2026-11-28
logsource:
    product: linux
    service: auth
detection:
    selection_success:
        Message|contains: 'Accepted password'
    condition: selection_success
falsepositives:
    - User eventually remembering the correct password after typos
level: critical
tags:
    - attack.persistence
    - attack.privilege_escalation
    - attack.defense_evasion
    - attack.initial_access
    - attack.t1078
    - attack.credential_access
    - attack.t1110
```

Note: Sigma's base syntax cannot express "success after N failures" in a single rule. Deploy this as a temporal correlation with the brute-force rule above (Sigma `correlation: type: temporal`, `group-by: SourceIp, User`, `timespan: 30m`, with the brute-force rule as the preceding event), or use the SPL in section 3, which implements the windowing logic directly. The rule is kept at `critical` because when correlated it means an account was breached; on its own it will be noisy, which the falsepositives field records.
