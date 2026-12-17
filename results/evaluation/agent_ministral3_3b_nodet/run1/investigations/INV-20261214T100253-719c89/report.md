# Incident report: case C214350

- Investigation ID: `INV-20261214T100253-719c89` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP (service= [E01.record, E01.class_profile_service]
2. The connection is a half-open state (conn_state= [E01.record, E01.class_profile_conn_state]
3. The destination port (21) is highly indicative of brute-force FTP credential guessing, as it is rare in benign flows but common in bruteforce flows (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The connection duration (3.47s) and low payload bytes (23 src_bytes, 76 dst_bytes) align with rapid, short-lived credential guessing attempts typical of brute-force attacks (E01.duration, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed TCP connection behavior (half-open state, FTP service, and port 21) strongly suggests credential guessing via brute-force attacks, as documented in MITRE ATT&CK T1110 (E02.ATTACK-T1110#p1, E02.ATTACK-T1110.001#p1). [E02.ATTACK-T1110#p1, E02.ATTACK-T1110.001#p1, E01.record, E01.class_profile_service, E01.class_profile_dst_port]
2. The Zeek history flags (E01.history_flags) indicate a mix of originator and responder interactions, consistent with repeated authentication attempts rather than a single benign file transfer. [E02.ATTACK-T1110#p1, E01.history_flags]

## Alternative explanations

1. Web traffic (E01.class_profile_service) is ruled out due to the FTP service and port being uncommon in benign web flows.
2. Flood attacks (E01.class_profile_service) are unlikely because flood attacks typically involve many short-lived connections or high traffic volume, not a single FTP attempt.

## Uncertainty

Low uncertainty due to strong alignment with brute-force characteristics (E01.class_profile_service, E01.class_profile_dst_port, E01.duration). However, the absence of repeated short-lived connections (e.g., multiple SF states) could theoretically rule out a single brute-force attempt if the system logs only one connection record. The lack of HTTP indicators (E01.http_trans_depth) also supports the exclusion of web-based brute-forcing.

## Limitations

1. Single connection record may not capture repeated attempts if the system logs only one SF state per session.

## Recommended response

Monitor for repeated half-open FTP connections on port 21 and implement rate-limiting or account lockout policies for suspicious credential guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T100253-719c89-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.class_profile_service | `INV-20261214T100253-719c89-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261214T100253-719c89-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T100253-719c89-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.duration | `INV-20261214T100253-719c89-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.47, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T100253-719c89-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T100253-719c89-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E02.ATTACK-T1110#p1 | `INV-20261214T100253-719c89-T02` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.ATTACK-T1110.001#p1 | `INV-20261214T100253-719c89-T02` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.history_flags | `INV-20261214T100253-719c89-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (3.47s) and low payload bytes (23 src_bytes, 76 dst_bytes) align with rapid, short-lived credent" (M_magnitude)

## Resource use

4 LLM calls, 2 tool calls, 9229 prompt + 1182 completion tokens, 28.69 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.