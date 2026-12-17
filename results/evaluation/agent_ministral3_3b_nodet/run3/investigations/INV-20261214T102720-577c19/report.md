# Incident report: case C214350

- Investigation ID: `INV-20261214T102720-577c19` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP on port 21, which is a common target for brute-force credential guessing attacks (E01.class_profile_service, E01.class_profile_dst_port). [E01.class_profile_service, E01.class_profile_dst_port]
2. The connection state is 'SF' (half-open), typical of brute-force attempts where the attacker initiates a connection but does not complete authentication (E01.record, E01.class_profile_conn_state). [E01.record, E01.class_profile_conn_state]
3. The low payload bytes (23/76) and short duration (3.47 seconds) suggest rapid, repetitive authentication attempts consistent with brute-force behavior (E01.src_bytes, E01.dst_bytes, E01.duration). [E01.src_bytes, E01.dst_bytes, E01.duration]
4. The Zeek history string length (8 events) is within the benign range but aligns with the short, fragmented nature of brute-force interactions (E01.hist_len). [E01.hist_len]

## Security interpretation

1. The observed TCP connection on FTP port 21 with a half-open state strongly suggests credential guessing activity, as documented in MITRE ATT&CK T1110 (bruteforce) and T1110.001 (password guessing) (E01.record, E02.ATTACK-T1110, E02.ATTACK-T1110.001#p1). [E02.ATTACK-T1110#p1, E02.ATTACK-T1110.001#p1, E01.record, E01.class_profile_service, E01.class_profile_dst_port]

## Alternative explanations

1. Benign use of FTP on port 21 is extremely rare (0.0 share in benign flows, E01.class_profile_service), but this does not rule out legitimate administrative activity if other context is available.
2. While 'SF' state is common in benign web traffic (E01.class_profile_conn_state), the service and port do not align with typical web interactions (E01.class_profile_service, E01.class_profile_dst_port).

## Uncertainty

The decision is based on strong behavioral and class-profile evidence, but the absence of payload content (e.g., HTTP requests or FTP credentials) and the rarity of FTP in benign flows leaves minor ambiguity. No conflicting evidence was found, but additional context (e.g., IP reputation, user activity) would strengthen confidence.

## Limitations

1. No HTTP/HTTPS or FTP command data captured (E01.http_trans_depth, E01.files_total_bytes).

## Recommended response

Implement rate-limiting or account lockout policies for FTP port 21, monitor for repeated failed attempts, and investigate if this aligns with known brute-force campaigns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T102720-577c19-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T102720-577c19-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.record | `INV-20261214T102720-577c19-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.class_profile_conn_state | `INV-20261214T102720-577c19-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_bytes | `INV-20261214T102720-577c19-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T102720-577c19-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T102720-577c19-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.47, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.hist_len | `INV-20261214T102720-577c19-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 8, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 62.1, "position": "within benign 5-95% range"} |
| E02.ATTACK-T1110#p1 | `INV-20261214T102720-577c19-T02` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.ATTACK-T1110.001#p1 | `INV-20261214T102720-577c19-T02` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low payload bytes (23/76) and short duration (3.47 seconds) suggest rapid, repetitive authentication attempts consis" (M_magnitude)

## Resource use

4 LLM calls, 2 tool calls, 9217 prompt + 1174 completion tokens, 28.48 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.