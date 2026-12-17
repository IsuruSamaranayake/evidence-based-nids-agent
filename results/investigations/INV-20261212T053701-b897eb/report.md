# Incident report: case C020832

- Investigation ID: `INV-20261212T053701-b897eb` (standard run, configuration `scripted`)
- Model: scripted-policy ( ), Ollama n/a
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The detector predicted bruteforce with score 0.67. [E02.prediction]
2. The traffic record was inspected. [E01.record]

## Security interpretation

1. Knowledge retrieved for the predicted class. [E04.ATTACK-T1110#p1]

## Alternative explanations

1. Not assessed by the scripted policy.

## Uncertainty

Decision equals the detector output; no reasoning over the evidence.

## Limitations

1. Scripted policy.

## Recommended response

Human review.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T053701-b897eb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.67, "output_scale": "Random Forest class score = fraction of tree votes (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261212T053701-b897eb-T01` | observation | {"record_id": "C020832", "proto": "tcp", "service": "-", "conn_state": "S0", "history": "S", "dst_port": 21114} |
| E04.ATTACK-T1110#p1 | `INV-20261212T053701-b897eb-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 3/3
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 4 tool calls, 0 prompt + 0 completion tokens, 6.85 s total (5.958 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.