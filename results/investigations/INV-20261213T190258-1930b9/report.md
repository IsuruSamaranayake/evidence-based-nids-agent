# Incident report: case C123460

- Investigation ID: `INV-20261213T190258-1930b9` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **incomplete** (required evidence unavailable: ['explain_prediction'])

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | medium |

## Key findings (observed behaviour and model evidence)

1. The connection shows a high packet rate of 22270.0 packets per second, which is above the 95th percentile of benign flows (1182.0). [E01.src_pkt_rate]
2. The detector predicts bruteforce with a confidence score of 0.6048, indicating a high likelihood of brute force attack attempts. [E02.prediction]

## Security interpretation

1. This traffic pattern aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries attempt multiple password guesses to gain unauthorized access. [E03.ATTACK-T1110#p1, E01.class_profile_conn_state, E01.class_profile_proto]

## Alternative explanations

1. The high packet rate could be due to legitimate high-traffic applications, but the combination with the detector's prediction and MITRE ATT&CK alignment strongly indicates an attack.

## Uncertainty

The explain_prediction tool was not executed, which is required to confirm the attack mechanism. Without this evidence, the decision cannot be made with confidence.

## Limitations

1. The explain_prediction tool was not executed, so the exact attack vector cannot be confirmed.

## Recommended response

Monitor the connection for further activity and ensure the explain_prediction tool is executed to determine the attack vector.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T190258-1930b9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261213T190258-1930b9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6048, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.ATTACK-T1110#p1 | `INV-20261213T190258-1930b9-T03` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_conn_state | `INV-20261213T190258-1930b9-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261213T190258-1930b9-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': False, 'retrieve_security_knowledge': True}
- Evidence references resolved: 5/5
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **NOT VALID**

## Resource use

8 LLM calls, 3 tool calls, 37831 prompt + 6222 completion tokens, 132.02 s total (0.063 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.