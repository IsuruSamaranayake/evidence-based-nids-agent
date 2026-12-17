# Incident report: case C137995

- Investigation ID: `INV-20261215T223239-186e48` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is observed in this flow, which occurs in only 0.0004% of benign reference flows (E01.benign_share_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The detector predicts probe with 99.69% confidence (E02.prediction), supported by SHAP contributions from conn_state_REJ (contribution 0.1262, E03.shap_conn_state_REJ) and dst_port 14651 (contribution 0.064, E03.shap_dst_port). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_dst_port]

## Security interpretation

1. This flow aligns with MITRE CAPEC-300 (port scanning) where connection attempts are rejected (E04.CAPEC-300#p1), indicating a probe attack. [E04.CAPEC-300#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The service field is '-', which is common in probe attacks (E01.benign_share_service), but the low byte counts (src_bytes=0, dst_bytes=0) suggest minimal traffic, consistent with a quick scan.

## Uncertainty

The destination port 14651 is non-standard, but MITRE CAPEC-300 confirms port scanning can target arbitrary ports (E04.CAPEC-300#p1). The evidence is highly specific to probe, with no conflicting benign indicators.

## Limitations

1. The flow has no payload bytes (src_bytes=0, dst_bytes=0), which could indicate a non-interactive scan (E01.src_bytes, E01.dst_bytes).

## Recommended response

Block port 14651 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T223239-186e48-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261215T223239-186e48-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E02.prediction | `INV-20261215T223239-186e48-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261215T223239-186e48-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1262, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261215T223239-186e48-T03` | explanation | {"feature": "dst_port", "value": 14651, "contribution": 0.064, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261215T223239-186e48-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261215T223239-186e48-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 6 tool calls, 14061 prompt + 3260 completion tokens, 70.09 s total (0.405 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.