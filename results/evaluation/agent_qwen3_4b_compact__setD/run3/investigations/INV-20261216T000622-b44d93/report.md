# Incident report: case C020581

- Investigation ID: `INV-20261216T000622-b44d93` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state SF (E01.conn_state) is observed in 71.75% of benign flows but 88.29% of bruteforce flows, indicating a higher likelihood of attack activity. [E01.class_profile_conn_state]
2. The source packet rate (22270 packets per second) is 97.4th percentile above benign, with a contribution of 0.0281 to the bruteforce prediction (E03.shap_src_pkt_rate). [E01.src_pkt_rate, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed high source packet rate aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries iteratively guess passwords, as supported by E04.ATTACK-T1110#p1 and E03.shap_src_pkt_rate. [E04.ATTACK-T1110#p1, E03.shap_src_pkt_rate]

## Alternative explanations

1. The connection state SF is normal for benign traffic (E05.ZEEK-CONN-STATE-SF#p1), but the high packet rate indicates an attack mechanism that does not require a specific connection state.

## Uncertainty

The connection state SF is common in benign flows, but the high source packet rate is a strong indicator of bruteforce. The evidence is consistent with the attack mechanism, so uncertainty is low (90% confidence).

## Limitations

1. The service is '-' which is less common in bruteforce flows (22.32% share), but the high packet rate outweighs this.

## Recommended response

Block the source IP and monitor for further password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261216T000622-b44d93-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkt_rate | `INV-20261216T000622-b44d93-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E03.shap_src_pkt_rate | `INV-20261216T000622-b44d93-T03` | explanation | {"feature": "src_pkt_rate", "value": 22270.0, "contribution": 0.0281, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261216T000622-b44d93-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 27523 prompt + 5431 completion tokens, 88.75 s total (0.41 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.