# Incident report: case C216642

- Investigation ID: `INV-20261212T075141-8b280f` (selftest run, configuration `scripted`)
- Model: scripted-policy ( ), Ollama n/a
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The detector predicted benign with score 0.9549. [E02.prediction]
2. The traffic record was inspected. [E01.record]

## Security interpretation

1. Knowledge retrieved for the predicted class. [E04.ZEEK-CONN-STATE-S0#p1]

## Alternative explanations

1. Not assessed by the scripted policy.

## Uncertainty

Decision equals the detector output; no reasoning over the evidence.

## Limitations

1. Scripted policy.

## Recommended response

No action.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T075141-8b280f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9549, "output_scale": "Random Forest class score = fraction of tree votes (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261212T075141-8b280f-T01` | observation | {"record_id": "C216642", "proto": "udp", "service": "dns", "conn_state": "S0", "history": "D", "dst_port": 5353} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261212T075141-8b280f-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 3/3
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 4 tool calls, 0 prompt + 0 completion tokens, 1.03 s total (0.754 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.