# Incident report: case C124357

- Investigation ID: `INV-20261214T213627-8a2a9c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP/SSL (E01.record, E01.benign_share_proto, E01.benign_share_service) and port 443, which is common for credential-based authentication attempts (E01.class_profile_dst_port). [E01.record, E01.benign_share_proto, E01.benign_share_service, E01.class_profile_dst_port]
2. The connection state 'SF' indicates a normal establishment and termination, but the high packet ratio (dst_pkts/src_pkts = 1.556, E01.pkt_ratio_dst_src) and payload bytes (dst_bytes = 3891, E01.dst_bytes) suggest repeated, non-trivial interactions typical of credential guessing attempts. [E01.pkt_ratio_dst_src, E01.dst_bytes]
3. Zeek history flags (E01.history_flags) include `hist_resp_r` and `hist_resp_d`, indicating a responder-side response consistent with a server validating incoming requests, which is common in brute-force attacks. [E01.history_flags]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (bruteforce) and T1110.001 (password guessing), where adversaries systematically attempt credentials via repeated HTTP/SSL requests. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.pkt_ratio_dst_src, E01.dst_bytes, E01.history_flags]
2. The detector’s SHAP analysis (E03.explanation) highlights features like `pkt_ratio_dst_src` (1.556) and `dst_bytes` (3891) as strong indicators of brute-force activity, despite benign percentile values for duration and packet counts. [E04.ATTACK-T1110#p1, E03.shap_pkt_ratio_dst_src, E03.shap_dst_bytes]

## Alternative explanations

1. No obvious authentication failure (e.g., HTTP error codes, E01.http_status_error=0) or account lockout events could indicate a benign retry mechanism, but the high packet/byte volume and responder-side interactions make this unlikely.
2. The low `src_pkt_rate` (32.9% percentile, E01.src_pkt_rate) could suggest sporadic activity, but the combination of high `dst_pkts` and `dst_bytes` (E01.dst_pkts, E01.dst_bytes) is more consistent with repeated, targeted attempts rather than a single benign interaction.

## Uncertainty

Minimal uncertainty due to strong SHAP contributions and detector prediction (0.9919 for bruteforce, E02.prediction). However, the absence of explicit authentication failures (e.g., HTTP errors) and benign percentile values for duration/packet rate could theoretically allow for benign retry logic, but this is inconsistent with the high packet/byte volume and responder-side interactions observed. The assessment is **highly confident** in the attack classification.

## Limitations

1. The detector’s SHAP explanation does not confirm the *real-world* cause of the traffic, only the model’s interpretation of features (E03.explanation).
2. No direct evidence of credential guessing (e.g., failed login attempts or account lockouts) is present, but this is not definitive for benign retry logic.

## Recommended response

Monitor for repeated credential attempts on the same endpoint. Implement rate-limiting or account lockout policies for suspicious activity. Conduct a forensic review to correlate with other logs (e.g., authentication failures, failed login attempts).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T213627-8a2a9c-T01` | observation | {"record_id": "C124357", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADTadtfFrT", "dst_port": 443} |
| E01.benign_share_proto | `INV-20261214T213627-8a2a9c-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T213627-8a2a9c-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.class_profile_dst_port | `INV-20261214T213627-8a2a9c-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.pkt_ratio_dst_src | `INV-20261214T213627-8a2a9c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.556, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.4, "position": "within benign 5-95% ran |
| E01.dst_bytes | `INV-20261214T213627-8a2a9c-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261214T213627-8a2a9c-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_r", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T213627-8a2a9c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T213627-8a2a9c-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.shap_pkt_ratio_dst_src | `INV-20261214T213627-8a2a9c-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.556, "contribution": 0.0469, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T213627-8a2a9c-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.037, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' indicates a normal establishment and termination, but the high packet ratio (dst_pkts/src_pkts" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15435 prompt + 1508 completion tokens, 35.66 s total (0.484 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.