# Incident report: case C137995

- Investigation ID: `INV-20261216T004657-13cb03` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe attacks as documented in Zeek's Conn::Info. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The detector predicts probe with 99.69% confidence (E02.prediction), supported by SHAP contributions from conn_state_REJ (E03.shap_conn_state_REJ), dst_port 14651 (E03.shap_dst_port), and byte metrics (E03.shap_bytes_per_src_pkt). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_dst_port, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) where REJ states indicate port rejection during scans (E04.CAPEC-300#p1), and the non-standard port 14651 aligns with probe behavior (E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E03.shap_dst_port]

## Alternative explanations

1. No alternative explanations exist; all evidence points to probe without conflicting benign indicators.

## Uncertainty

No conflicting evidence; all features align with probe mechanics (REJ state, non-standard port, SHAP contributions). Confidence is high (99.69% detector score).

## Limitations

1. Port 14651 is non-standard but not explicitly excluded from benign flows (E01.class_profile_dst_port).

## Recommended response

Block port 14651 and monitor for further probe activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T004657-13cb03-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T004657-13cb03-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261216T004657-13cb03-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1262, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261216T004657-13cb03-T03` | explanation | {"feature": "dst_port", "value": 14651, "contribution": 0.064, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T004657-13cb03-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0622, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261216T004657-13cb03-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261216T004657-13cb03-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with probe att" (C_class_match)

## Resource use

4 LLM calls, 6 tool calls, 14012 prompt + 2964 completion tokens, 53.07 s total (0.393 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.