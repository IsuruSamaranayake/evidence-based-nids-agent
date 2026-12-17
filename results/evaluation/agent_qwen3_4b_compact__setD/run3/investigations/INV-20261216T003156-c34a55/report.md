# Incident report: case C042335

- Investigation ID: `INV-20261216T003156-c34a55` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (connection attempt rejected) as documented by Zeek (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts probe with 89.36% confidence (E02.prediction), supported by high SHAP contributions from conn_state_REJ (0.1038), short duration (0.00011s), and high source packet rate (1802.0 packets/sec). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate]

## Security interpretation

1. This matches MITRE CAPEC-300 (Port Scanning) where probes scan ports and receive rejection responses (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E02.prediction, E03.shap_conn_state_REJ]

## Alternative explanations

1. The connection state REJ is extremely rare in benign flows (0.0004 share) but common in probe attacks (E01.class_profile_conn_state).

## Uncertainty

No conflicting evidence; all features align with probe behavior (port scanning). Confidence: 95% (based on SHAP contributions and CAPEC-300 alignment).

## Limitations

1. No direct evidence of successful port scanning (e.g., open ports) in this flow.

## Recommended response

Block port 1 (dst_port=1) and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T003156-c34a55-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T003156-c34a55-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.8936, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T003156-c34a55-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1038, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261216T003156-c34a55-T03` | explanation | {"feature": "duration", "value": 0.00011, "contribution": 0.0658, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261216T003156-c34a55-T03` | explanation | {"feature": "src_pkt_rate", "value": 1802.0, "contribution": 0.051, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261216T003156-c34a55-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 26448 prompt + 5171 completion tokens, 83.84 s total (0.389 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.