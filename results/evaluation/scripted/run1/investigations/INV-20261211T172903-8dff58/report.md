# Incident report: case C032996

- Investigation ID: `INV-20261211T172903-8dff58` (standard run, configuration `scripted`)
- Model: scripted-policy ( ), Ollama n/a
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | None | none |

## Key findings (observed behaviour and model evidence)

1. The detector predicted benign with score 0.9779. [E02.prediction]

## Security interpretation

1. Retrieved knowledge for the predicted class. [E04.ZEEK-CONN-STATE-S1#p1]

## Alternative explanations

1. Not assessed by the scripted policy.

## Uncertainty

Decision equals the detector output.

## Limitations

1. Scripted policy: no reasoning over the evidence.

## Recommended response

No action.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261211T172903-8dff58-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9779, "output_scale": "Random Forest class score = fraction of tree votes (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261211T172903-8dff58-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 2/2
- Claims: 2, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 4 tool calls, 0 prompt + 0 completion tokens, 4.24 s total (4.095 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.