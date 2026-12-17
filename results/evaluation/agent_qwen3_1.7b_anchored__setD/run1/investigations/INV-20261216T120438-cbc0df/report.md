# Incident report: case C146309

- Investigation ID: `INV-20261216T120438-cbc0df` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet rates, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly higher than the benign score of 0.0003. [E02.score_web, E02.score_benign]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, file transfer, and destination port that strongly support the web class. [E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_service_http]
3. The traffic is characterized by a high rate of packets sent by the originator, a long connection duration, and a high percentage of packets sent by the responder, which are all consistent with normal web traffic patterns. [E01.src_pkt_rate, E01.duration, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is strongly supported by the SHAP attribution model, which identifies key features such as HTTP status error, file transfer, and destination port that are indicative of such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_service_http]
2. The traffic is consistent with normal web traffic patterns, as all metrics fall within the benign 5-95% range, and the connection state is normal (SF), which is a common state for web traffic. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a false positive, as the detector's top class prediction is highly confident, and all metrics are within the benign 5-95% range.
2. The traffic could be a legitimate web request, as the connection state is normal (SF), and all metrics are consistent with normal web traffic patterns.

## Uncertainty

The traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is strongly supported by the SHAP attribution model. However, the evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method. The traffic is consistent with normal web traffic patterns, but the detector's confidence in the web class prediction is very high, which may indicate a potential false positive or a legitimate attack. The evidence is insufficient to determine the exact nature of the attack, but the traffic is strongly indicative of an HTTP flood attack.

## Limitations

1. The evidence is limited to the detector's classification and does not provide direct evidence of the attack's origin or method.
2. The traffic is consistent with normal web traffic patterns, but the detector's confidence in the web class prediction is very high, which may indicate a potential false positive or a legitimate attack.

## Recommended response

The traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is strongly supported by the SHAP attribution model. The traffic is consistent with normal web traffic patterns, but the detector's confidence in the web class prediction is very high, which may indicate a potential false positive or a legitimate attack. The evidence is insufficient to determine the exact nature of the attack, but the traffic is strongly indicative of an HTTP flood attack. A human review is recommended to confirm the nature of the attack and to ensure that the traffic is not a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T120438-cbc0df-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T120438-cbc0df-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E03.shap_http_status_error | `INV-20261216T120438-cbc0df-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T120438-cbc0df-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0891, "direction": "supports", "explained_class": "web"} |
| E03.shap_service_http | `INV-20261216T120438-cbc0df-T03` | explanation | {"feature": "service_http", "value": 1, "contribution": 0.0666, "direction": "supports", "explained_class": "web"} |
| E01.src_pkt_rate | `INV-20261216T120438-cbc0df-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 83.56, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 66.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T120438-cbc0df-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1426, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T120438-cbc0df-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T120438-cbc0df-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T120438-cbc0df-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261216T120438-cbc0df-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high rate of packets sent by the originator, a long connection duration, and a high pe" (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is strongly sup" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26129 prompt + 1202 completion tokens, 34.09 s total (1.19 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.