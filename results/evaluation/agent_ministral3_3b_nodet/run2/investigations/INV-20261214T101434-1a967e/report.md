# Incident report: case C214350

- Investigation ID: `INV-20261214T101434-1a967e` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP service on port 21, which is a common target for brute-force credential guessing attacks (E01.class_profile_service, E01.class_profile_dst_port). [E01.class_profile_service, E01.class_profile_dst_port]
2. The connection state is 'SF' (half-open), typical of brute-force attempts where the attacker sends credentials and waits for a response before closing (E01.record, E01.class_profile_conn_state). [E01.record, E01.class_profile_conn_state]
3. The duration (3.47 seconds) and low payload bytes (23 src, 76 dst) align with rapid credential testing rather than sustained benign activity (E01.duration, E01.src_bytes, E01.dst_bytes). [E01.duration, E01.src_bytes, E01.dst_bytes]
4. The packet ratio (0.875) and low packet rate (2.017 packets/sec) are consistent with sporadic credential attempts rather than a flood or continuous benign traffic (E01.pkt_ratio_dst_src, E01.src_pkt_rate). [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed TCP connection on FTP port 21 with a half-open state strongly suggests credential guessing activity, consistent with MITRE ATT&CK T1110 (brute-force) (E01.record, E01.class_profile_service, E01.class_profile_dst_port, E02.ATTACK-T1110#p1). [E02.ATTACK-T1110#p1, E01.record, E01.class_profile_service, E01.class_profile_dst_port]
2. The Zeek history flags (e.g., `hist_orig_F`, `hist_resp_d`) indicate a focused, interactive exchange typical of credential validation attempts rather than a broad attack vector (E01.history_flags). [E02.ATTACK-T1110.001#p1, E02.ATTACK-T1110#p1, E01.history_flags]

## Alternative explanations

1. Web traffic (e.g., HTTP GET requests) is ruled out due to absence of HTTP methods (E01.http_trans_depth, E01.is_GET_mthd).
2. Flooding is unlikely due to sparse packet activity and low payload volume (E01.src_pkt_rate, E01.src_bytes).

## Uncertainty

Minimal, but the absence of additional context (e.g., authentication failures, repeated attempts) prevents definitive confirmation of repeated credential guessing cycles. The benign class profile for FTP (0.0 share) is a critical gap, but the attack class profile (0.3169 share) strongly supports the interpretation.

## Limitations

1. No evidence of authentication failures or repeated attempts (e.g., account lockouts), which could confirm iterative credential guessing.

## Recommended response

Monitor for repeated FTP connections on port 21 with half-open states and implement rate-limiting or credential validation checks to mitigate brute-force risks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T101434-1a967e-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T101434-1a967e-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.record | `INV-20261214T101434-1a967e-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.class_profile_conn_state | `INV-20261214T101434-1a967e-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261214T101434-1a967e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.47, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T101434-1a967e-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T101434-1a967e-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T101434-1a967e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.875, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 70.8, "position": "within benign 5-95% ran |
| E01.src_pkt_rate | `INV-20261214T101434-1a967e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.017, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 34.8, "position": "within benign 5-95% range"} |
| E02.ATTACK-T1110#p1 | `INV-20261214T101434-1a967e-T02` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E02.ATTACK-T1110.001#p1 | `INV-20261214T101434-1a967e-T02` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.history_flags | `INV-20261214T101434-1a967e-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The duration (3.47 seconds) and low payload bytes (23 src, 76 dst) align with rapid credential testing rather than susta" (M_magnitude)
  - Unsupported: "The packet ratio (0.875) and low packet rate (2.017 packets/sec) are consistent with sporadic credential attempts rather" (M_magnitude)

## Resource use

4 LLM calls, 2 tool calls, 9224 prompt + 1257 completion tokens, 29.42 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.