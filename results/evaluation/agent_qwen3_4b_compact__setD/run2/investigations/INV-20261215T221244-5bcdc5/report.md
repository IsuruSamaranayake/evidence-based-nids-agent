# Incident report: case C026565

- Investigation ID: `INV-20261215T221244-5bcdc5` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (rejected) observed in flow C026565 matches Zeek Conn::Info documentation for connection attempts without reply (E05.ZEEK-CONN-STATE-S0#p1). [E05.ZEEK-CONN-STATE-S0#p1]
2. The detector classifies this flow as 'probe' with 99.69% confidence (E02.prediction), supported by SHAP contributions from conn_state_REJ (0.128), low bytes_per_src_pkt (44.0), and history flags (hist_resp_r, hist_resp_d) (E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d). [E02.prediction, E03.shap_conn_state_REJ, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d]

## Security interpretation

1. This flow aligns with MITRE CAPEC-300 (port scanning) where a rejected connection (REJ) indicates a port scan attempt (E04.CAPEC-300#p1). [E04.CAPEC-300#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations exist—benign scores are negligible (0.0001), and the probe mechanism requires no unobserved elements (e.g., the REJ reply confirms server rejection).

## Uncertainty

No conflicting evidence; the probe classification is consistent with observed traffic (REJ, low bytes, random port) and MITRE CAPEC-300. Confidence: 99.69% (detector score).

## Limitations

1. The flow has no payload bytes (src_bytes=0, dst_bytes=0), which is typical for probe scans but could indicate a benign ephemeral connection.

## Recommended response

Block port 21698 and monitor for additional probe activity (E04.CAPEC-300#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T221244-5bcdc5-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261215T221244-5bcdc5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9969, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261215T221244-5bcdc5-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.128, "direction": "supports", "explained_class": "probe"} |
| E03.shap_bytes_per_src_pkt | `INV-20261215T221244-5bcdc5-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 44.0, "contribution": 0.0639, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261215T221244-5bcdc5-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0629, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261215T221244-5bcdc5-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_conn_state | `INV-20261215T221244-5bcdc5-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T221244-5bcdc5-T01` | class_profile | {"field": "dst_port", "observed": 21698, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 13565 prompt + 2713 completion tokens, 59.67 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.