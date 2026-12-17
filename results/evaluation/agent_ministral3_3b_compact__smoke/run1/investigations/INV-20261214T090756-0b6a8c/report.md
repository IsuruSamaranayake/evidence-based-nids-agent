# Incident report: case C123460

- Investigation ID: `INV-20261214T090756-0b6a8c` (smoke run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) occurs in 0.7175 of benign reference flows (E01.benign_share_conn_state), but also aligns with 0.8829 of bruteforce flows (E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate of 22270 packets per second exceeds the 95th percentile of benign flows (97.4%, benign 5-95% range [0.1212, 1182.0] pps) (E01.src_pkt_rate), though this feature alone is not definitive for brute-force detection. [E01.src_pkt_rate]

## Security interpretation

1. The flow lacks HTTP methods (e.g., GET, POST) or authentication failures (e.g., HTTP 401 errors), which are common in credential-guessing attacks (T1110.001, T1110) (E01.is_GET_mthd, E01.http_status_error). [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E01.is_GET_mthd, E01.http_status_error]
2. The destination port 8080 is common for web services (e.g., APIs, web servers) rather than brute-force attempts, which often target ports like 21 (FTP) or 22 (SSH) (E01.class_profile_dst_port). [E04.ATTACK-T1110#p1, E01.class_profile_dst_port]

## Alternative explanations

1. The flow resembles benign web traffic due to its connection state 'SF' and port 8080, which are typical for legitimate HTTP communication (E01.class_profile_dst_port, E05.ZEEK-CONN-STATE-SF#p1).

## Uncertainty

Conflicting evidence exists: while the detector predicts bruteforce (score 0.6048) due to high packet rate and SHAP contributions (E02.prediction, E03.explanation), the absence of HTTP authentication attempts and benign connection state 'SF' suggests benign or non-attack behavior. Missing evidence includes explicit authentication failure logs or repeated connection attempts. The model’s margin for classification is weak, and no definitive attack indicators (e.g., XSS/SQL payloads) are present (E06.OWASP_XSS-1#p2, E06.CAPEC-66#p1).

## Limitations

1. Insufficient evidence for attack classification due to conflicting benign/bruteforce indicators (E01.benign_share_conn_state, E01.class_profile_conn_state).
2. Detector prediction relies on weak SHAP contributions (e.g., bytes_per_dst_pkt, hist_resp_d) that do not uniquely identify brute-force (E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d).

## Recommended response

Further investigation is required to confirm the nature of the traffic. Consider cross-referencing with application-layer logs (e.g., HTTP request logs) to validate the absence of credential guessing attempts or authentication failures. If this is part of a web service, ensure proper rate-limiting is in place to mitigate potential abuse.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T090756-0b6a8c-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261214T090756-0b6a8c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261214T090756-0b6a8c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T090756-0b6a8c-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T090756-0b6a8c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.is_GET_mthd | `INV-20261214T090756-0b6a8c-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T090756-0b6a8c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T090756-0b6a8c-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow lacks HTTP methods (e.g., GET, POST) or authentication failures (e.g., HTTP 401 errors), which are common in cr" (N_numbers)

## Resource use

6 LLM calls, 6 tool calls, 20164 prompt + 1531 completion tokens, 38.04 s total (0.65 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.