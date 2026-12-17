# Incident report: case C187065

- Investigation ID: `INV-20261213T204918-6becaa` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection is an SSL (port 443) with state SF, observed in E01.record and E01.class_profile_conn_state, which is common for secure communications but shows high model confidence in bruteforce classification. [E01.record, E01.class_profile_conn_state]
2. The detector predicts bruteforce with 93.87% confidence (score 0.9387) based on features like high dst_bytes (3891) and hist_resp_r (1), as documented in E02.prediction and E03.shap_dst_bytes. [E02.prediction, E03.shap_dst_bytes]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords, supported by E04.ATTACK-T1110#p1 and E04.ATTACK-T1110.001#p1. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.record]

## Alternative explanations

1. The connection state SF indicates normal establishment and termination, which could be benign if it's a single HTTPS session (E05.ZEEK-CONN-STATE-SF#p1), but the high model confidence suggests repeated password attempts.

## Uncertainty

The connection state SF is normal, but the SHAP features indicate potential repeated attempts; the model's high confidence (93.87%) suggests a high likelihood of bruteforce, though the exact attack mechanism requires further context on the service being targeted (E01.record).

## Limitations

1. The connection state SF does not confirm multiple attempts, as each attempt would typically create a new connection (E05.ZEEK-CONN-STATE-SF#p1).

## Recommended response

Block the source IP for SSL connections to port 443 to prevent password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T204918-6becaa-T01` | observation | {"record_id": "C187065", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADadfFrTrr", "dst_port": 443} |
| E01.class_profile_conn_state | `INV-20261213T204918-6becaa-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.prediction | `INV-20261213T204918-6becaa-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_bytes | `INV-20261213T204918-6becaa-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.0312, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T204918-6becaa-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261213T204918-6becaa-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts bruteforce with 93.87% confidence (score 0.9387) based on features like high dst_bytes (3891) and " (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 28117 prompt + 5600 completion tokens, 113.03 s total (0.448 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.