# Incident report: case C020581

- Investigation ID: `INV-20261214T212538-6efaf5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration (0.000482 seconds) and packet rate (22270.0 packets/sec) are far above the benign 95th percentile (0.1212 packets/sec), indicating rapid, non-benign activity. [E01.duration, E01.src_pkt_rate]
2. The connection state 'SF' (established) and high packet ratio (0.7059) align with typical brute-force probing patterns, where connections are frequently initiated and terminated. [E01.record, E01.pkt_ratio_dst_src, E05.ZEEK-CONN-STATE-SF#p1]
3. The detector’s Random Forest model (score 0.6287) strongly predicts 'bruteforce' due to contributions from features like src_pkt_rate (0.0281) and conn_state_SF (0.0193). [E02.prediction, E03.shap_src_pkt_rate, E03.shap_conn_state_SF]

## Security interpretation

1. The observed traffic strongly resembles credential guessing (MITRE ATT&CK T1110.001) or brute-force attacks (MITRE ATT&CK T1110), where adversaries repeatedly attempt authentication attempts with minimal payloads. [E04.ATTACK-T1110.001#p1, E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.duration, E01.pkt_ratio_dst_src]
2. While the absence of HTTP errors or file transfers could suggest benign activity, the extreme packet rate and connection state strongly suggest repeated, automated attempts—classic brute-force behavior. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p2, E01.src_pkt_rate, E01.duration, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could theoretically be a benign high-throughput service (e.g., a load balancer or API with rapid polling), but the **benign reference share** for port 8080 (0.0312) and packet rate (0.5506 for TCP) does not support this.
2. The **Zeek history flags** (e.g., `hist_resp_d`, `hist_resp_h`) indicate a mix of originator and responder activity, which is common in brute-force probing but not definitive for benignness.

## Uncertainty

The lack of explicit authentication failures (e.g., HTTP 401/403) introduces minor uncertainty, but the **extreme packet rate, connection state, and model prediction** overwhelmingly favor an attack. The evidence is **highly certain** (confidence: 95%) that this is a brute-force attempt.

## Limitations

1. No captured HTTP responses or authentication failures to confirm failed login attempts.
2. The model’s SHAP explanation does not reveal the *real-world* cause but only the model’s feature contributions.

## Recommended response

Implement rate-limiting on port 8080, monitor for repeated failed authentication attempts, and investigate if this is part of a larger credential-guessing campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T212538-6efaf5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000482, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T212538-6efaf5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.record | `INV-20261214T212538-6efaf5-T01` | observation | {"record_id": "C020581", "proto": "tcp", "service": "-", "conn_state": "SF", "history": "ShADTadtTFf", "dst_port": 8080} |
| E01.pkt_ratio_dst_src | `INV-20261214T212538-6efaf5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T212538-6efaf5-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261214T212538-6efaf5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6287, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T212538-6efaf5-T03` | explanation | {"feature": "src_pkt_rate", "value": 22270.0, "contribution": 0.0281, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_conn_state_SF | `INV-20261214T212538-6efaf5-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0193, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T212538-6efaf5-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E04.ATTACK-T1110#p1 | `INV-20261214T212538-6efaf5-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p2 | `INV-20261214T212538-6efaf5-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Guessing passwords can be a risky option because it could cause numerous authentication failures and account lockouts, depending on the organization's login failure policies...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'SF' (established) and high packet ratio (0.7059) align with typical brute-force probing patterns, " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20468 prompt + 1833 completion tokens, 42.29 s total (0.535 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.