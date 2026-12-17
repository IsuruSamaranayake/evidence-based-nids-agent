# Incident report: case C031164

- Investigation ID: `INV-20261212T125737-e71443` (energytest2 run, configuration `scripted`)
- Model: scripted-policy ( ), Ollama n/a
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The detector predicted bruteforce with score 1.0. [E02.prediction]
2. The traffic record was inspected. [E01.record]

## Security interpretation

1. Knowledge retrieved for the predicted class. [E04.ATTACK-T1110.001#p1]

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
| E02.prediction | `INV-20261212T125737-e71443-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = fraction of tree votes (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261212T125737-e71443-T01` | observation | {"record_id": "C031164", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E04.ATTACK-T1110.001#p1 | `INV-20261212T125737-e71443-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 3/3
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 4 tool calls, 0 prompt + 0 completion tokens, 2.11 s total (1.406 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.