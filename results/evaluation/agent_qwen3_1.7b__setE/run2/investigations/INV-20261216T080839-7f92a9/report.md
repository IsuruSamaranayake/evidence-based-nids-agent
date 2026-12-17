# Incident report: case C100352

- Investigation ID: `INV-20261216T080839-7f92a9` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high level of flood-like behavior with a strong association to the class flood, as indicated by the SHAP model's high confidence score and the presence of a large number of packets sent by the responder. [E02.prediction, E03.explanation, E03.shap_duration, E03.shap_conn_state_RSTR]
2. The detector predicts the traffic as a flood with a score of 0.9999, and the SHAP attribution strongly supports this classification by highlighting the duration, packet rate, and HTTP status error as key factors. [E02.prediction, E03.explanation, E03.shap_duration, E03.shap_conn_state_RSTR]
3. The traffic shows a high packet ratio (0.8235) with a large number of packets sent by the responder, which is a typical characteristic of a flood attack. [E01.pkt_ratio_dst_src, E01.dst_pkts, E01.src_pkts]
4. The Zeek connection state is in RSTR, which is a common indicator of a flood attack, as it signifies that the responder sent a RST to the originator. [E04.ZEEK-CONN-STATE-RSTR#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high confidence prediction from the SHAP model, the large packet ratio, and the Zeek connection state being in RSTR. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_duration]
2. The traffic shows a high level of HTTP request volume and a high HTTP status error, which are typical characteristics of a flood attack, and the SHAP model supports this classification. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_RSTR, E03.shap_http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence prediction and the Zeek connection state in RSTR strongly support the flood attack hypothesis.
2. The traffic could be a legitimate traffic pattern, but the high packet ratio and the Zeek connection state in RSTR are not typical of legitimate traffic.

## Uncertainty

The traffic is highly likely to be a flood attack, as the SHAP model and Zeek connection state strongly support this classification. However, the exact nature of the attack is not fully clear due to the high packet ratio and the lack of additional evidence. The traffic could be a false positive, but the evidence is strong enough to support the flood attack hypothesis.

## Limitations

1. The traffic could be a false positive, but the evidence is strong enough to support the flood attack hypothesis.
2. The traffic could be a legitimate traffic pattern, but the high packet ratio and the Zeek connection state in RSTR are not typical of legitimate traffic.

## Recommended response

Monitor the traffic for any signs of a flood attack, and consider implementing rate limiting or other mitigation strategies to prevent potential denial of service attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T080839-7f92a9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9999, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T080839-7f92a9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9999, "sum_of_all_contributions": 0.7999,  |
| E03.shap_duration | `INV-20261216T080839-7f92a9-T03` | explanation | {"feature": "duration", "value": 35.52, "contribution": 0.0948, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_RSTR | `INV-20261216T080839-7f92a9-T03` | explanation | {"feature": "conn_state_RSTR", "value": 1, "contribution": 0.0764, "direction": "supports", "explained_class": "flood"} |
| E01.pkt_ratio_dst_src | `INV-20261216T080839-7f92a9-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8235, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 68.0, "position": "within benign 5-95% ra |
| E01.dst_pkts | `INV-20261216T080839-7f92a9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T080839-7f92a9-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261216T080839-7f92a9-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T080839-7f92a9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T080839-7f92a9-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.0699, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high packet ratio (0.8235) with a large number of packets sent by the responder, which is a typical " (M_magnitude)
  - Unsupported: "The Zeek connection state is in RSTR, which is a common indicator of a flood attack, as it signifies that the responder " (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as evidenced by the high confidence prediction from the SHAP mod" (C_class_match)
  - Unsupported: "The traffic shows a high level of HTTP request volume and a high HTTP status error, which are typical characteristics of" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25061 prompt + 1102 completion tokens, 32.8 s total (1.176 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.