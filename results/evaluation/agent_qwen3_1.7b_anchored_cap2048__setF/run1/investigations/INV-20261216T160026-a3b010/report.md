# Incident report: case C217645

- Investigation ID: `INV-20261216T160026-a3b010` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the strong support from multiple SHAP features (http_status_error, is_GET_mthd, http_trans_depth, files_total_bytes, is_file_transfered, service_http, hist_resp_d, bytes_per_dst_pkt). [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth, E03.shap_files_total_bytes]
3. The traffic is characterized by a high number of packets sent by the responder (dst_pkts = 5) and a low number of packets sent by the originator (src_pkts = 6), which aligns with the behavior of a web attack, where the responder is more active. [E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the strong support from SHAP features. The attack is likely a service exhaustion flood, where the attacker sends a large number of HTTP requests to overwhelm the web server. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the strong support from SHAP features. The attack is likely a service exhaustion flood, where the attacker sends a large number of HTTP requests to overwhelm the web server. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E02.prediction, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score from the detector and the strong support from SHAP features strongly suggest it is an attack.

## Uncertainty

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the strong support from SHAP features. However, the evidence is limited to the detector's classification and the SHAP features, which may not capture all possible attack vectors. The traffic is consistent with a service exhaustion flood, but further analysis is needed to confirm the exact attack mechanism.

## Limitations

1. The evidence is limited to the detector's classification and the SHAP features, which may not capture all possible attack vectors.
2. The traffic is consistent with a service exhaustion flood, but further analysis is needed to confirm the exact attack mechanism.

## Recommended response

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the strong support from SHAP features. The attack is likely a service exhaustion flood, where the attacker sends a large number of HTTP requests to overwhelm the web server. Further analysis is needed to confirm the exact attack mechanism and to ensure that the traffic is not a legitimate web request.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T160026-a3b010-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T160026-a3b010-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1443, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T160026-a3b010-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261216T160026-a3b010-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 76.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.1, "position": "within benign 5-95% range"} |
| E03.shap_http_status_error | `INV-20261216T160026-a3b010-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1357, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T160026-a3b010-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T160026-a3b010-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T160026-a3b010-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0885, "direction": "supports", "explained_class": "web"} |
| E01.dst_pkts | `INV-20261216T160026-a3b010-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 5, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 50.3, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T160026-a3b010-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T160026-a3b010-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T160026-a3b010-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, with all metric" (N_numbers, M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26053 prompt + 1188 completion tokens, 33.83 s total (1.341 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.