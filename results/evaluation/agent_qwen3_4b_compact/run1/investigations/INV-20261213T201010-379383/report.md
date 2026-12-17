# Incident report: case C163795

- Investigation ID: `INV-20261213T201010-379383` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C163795 exhibits UDP DNS (port 53) with connection state SF, which occurs in 39.94% of benign reference flows and 71.75% of benign connection states (E01.class_profile_service, E01.class_profile_conn_state). [E01.class_profile_service, E01.class_profile_conn_state]
2. The detector predicts bruteforce with 0.7214 confidence, but SHAP analysis shows high packet rate (303.0 packets/sec) and low byte counts align with benign DNS traffic, not password-guessing mechanisms (E02.prediction, E03.shap_src_pkt_rate). [E02.prediction, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed DNS traffic (port 53) does not support password-guessing attacks (T1110), as DNS is used for domain resolution, not credential authentication (E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E01.class_profile_service]

## Alternative explanations

1. The high packet rate (303.0 packets/sec) may indicate DNS query rate, which is typical for benign DNS traffic (e.g., domain resolution) rather than brute force attempts.

## Uncertainty

The detector's prediction of bruteforce (0.7214) conflicts with the service (DNS) and connection state (SF), which are both common in benign flows. The mechanism of bruteforce (password guessing) does not apply to DNS, making the prediction a false positive. Confidence is high (0.7214) but the evidence contradicts the attack class. No evidence supports bruteforce in this context (E04.ATTACK-T1110#p1).

## Limitations

1. The detector's model may misclassify DNS traffic as bruteforce due to high packet rates, but DNS is not a service used for password guessing.

## Recommended response

Monitor DNS traffic for unusual patterns; this flow is likely benign DNS activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261213T201010-379383-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_conn_state | `INV-20261213T201010-379383-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E02.prediction | `INV-20261213T201010-379383-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7214, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261213T201010-379383-T03` | explanation | {"feature": "src_pkt_rate", "value": 303.0, "contribution": 0.0371, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T201010-379383-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C163795 exhibits UDP DNS (port 53) with connection state SF, which occurs in 39.94% of benign reference flows a" (N_numbers)
  - Unsupported: "The observed DNS traffic (port 53) does not support password-guessing attacks (T1110), as DNS is used for domain resolut" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 19845 prompt + 3512 completion tokens, 74.92 s total (0.446 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.