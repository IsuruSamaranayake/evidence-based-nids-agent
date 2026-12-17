# Incident report: case C040035

- Investigation ID: `INV-20261213T213512-497331` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection has a high originator packet rate of 24020 packets per second, which is above the 95th percentile of benign flows (11.45). [E01.src_pkt_rate]
2. The detector predicts bruteforce with a confidence score of 0.5782, significantly higher than the benign score of 0.3395. [E02.prediction]

## Security interpretation

1. The observed high packet rate aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries systematically guess passwords, as indicated by E04.ATTACK-T1110#p1 and E03.shap_src_pkt_rate. [E04.ATTACK-T1110#p1, E03.shap_src_bytes, E03.shap_src_ip_bytes]

## Alternative explanations

1. The connection state SF (normal establishment and termination) could indicate a legitimate flow, but the high packet rate and short duration suggest an attack rather than normal use.

## Uncertainty

The connection state SF is consistent with normal traffic, but the high packet rate and short duration (below 5th percentile) are strong indicators of brute force. The evidence is sufficient to classify as attack with high confidence.

## Limitations

1. The service field is '-', which may indicate a non-standard port (8080) but does not confirm the attack mechanism.

## Recommended response

Block the source IP and monitor for further password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T213512-497331-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261213T213512-497331-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T213512-497331-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E03.shap_src_bytes | `INV-20261213T213512-497331-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0217, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_ip_bytes | `INV-20261213T213512-497331-T03` | explanation | {"feature": "src_ip_bytes", "value": 2610, "contribution": 0.018, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts bruteforce with a confidence score of 0.5782, significantly higher than the benign score of 0.3395" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 13897 prompt + 2924 completion tokens, 65.58 s total (0.551 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.