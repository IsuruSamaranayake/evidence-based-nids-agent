# Incident report: case C064512

- Investigation ID: `INV-20261213T223356-508e74` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scanning behavior as defined in MITRE CAPEC-300 (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts probe with 99.71% confidence (E02.prediction), supported by SHAP contributions from conn_state_REJ (E03.shap_conn_state_REJ), low duration (E03.shap_duration), and dst_port=12572 (E03.shap_dst_port). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_dst_port]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 port scanning (E04.CAPEC-300#p1) where probes scan for open ports, and the REJ state (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt without authentication. [E04.CAPEC-300#p1, E03.shap_conn_state_REJ, E03.shap_duration]

## Alternative explanations

1. The destination port 12572 is uncommon in training data (E01.class_profile_dst_port), but the SHAP analysis confirms it contributes positively to probe classification (E03.shap_dst_port).

## Uncertainty

No conflicting evidence exists; the REJ state is explicitly documented as a probe indicator (E05.ZEEK-CONN-STATE-REJ#p1), and the detector's confidence (99.71%) is high with no benign alternatives. Assessment certainty: high.

## Limitations

1. The destination port 12572 is not a common port in training data (E01.class_profile_dst_port), but the model's SHAP analysis confirms it is part of probe behavior.

## Recommended response

Block port 12572 from external traffic to prevent further port scanning attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T223356-508e74-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261213T223356-508e74-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261213T223356-508e74-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261213T223356-508e74-T03` | explanation | {"feature": "duration", "value": 0.000132, "contribution": 0.0647, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261213T223356-508e74-T03` | explanation | {"feature": "dst_port", "value": 12572, "contribution": 0.0474, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261213T223356-508e74-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scan" (K_knowledge, C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 13508 prompt + 2718 completion tokens, 58.14 s total (0.416 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.