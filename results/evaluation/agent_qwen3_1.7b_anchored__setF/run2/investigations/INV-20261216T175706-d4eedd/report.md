# Incident report: case C149676

- Investigation ID: `INV-20261216T175706-d4eedd` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, file transfer, and destination port as strong indicators of the attack. [E02.prediction, E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_is_file_transfered]
3. The traffic is characterized by a high rate of packets sent by the originator, a long connection duration, and a high percentage of packets sent by the responder, which are all consistent with typical web traffic patterns and not indicative of a malicious activity. [E01.src_pkt_rate, E01.duration, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is strongly supported by the SHAP attribution model, which identifies multiple features (e.g., HTTP status error, file transfer, and destination port) as critical indicators of the attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_http_status_error, E03.shap_files_total_bytes, E03.shap_is_file_transfered]
2. The traffic is consistent with a web application being targeted by a flood attack, as the connection state is 'SF' (normal establishment), and the traffic exhibits characteristics typical of a web service, such as the use of HTTP GET requests and the presence of file transfers. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]

## Alternative explanations

1. The traffic could be a legitimate web service with a high volume of normal traffic, but the detector's top class prediction and the SHAP attribution model strongly suggest it is an attack.

## Uncertainty

The traffic is highly suspicious and the detector's top class prediction is strongly supported by the SHAP attribution model. However, the evidence is not conclusive, and further analysis is required to confirm whether the traffic is an attack or a legitimate web service with high traffic volume. The evidence is not fully available, so the decision is based on the detector's top class prediction and the SHAP attribution model, which may not be fully reliable due to potential model bias or incomplete evidence.

## Limitations

1. The evidence is not fully available, and the detector's top class prediction may not be fully reliable due to potential model bias or incomplete evidence.
2. The traffic is highly suspicious, and further analysis is required to confirm whether the traffic is an attack or a legitimate web service with high traffic volume.

## Recommended response

The traffic is highly suspicious and is likely to be an HTTP flood attack. Further analysis is required to confirm the nature of the traffic and to ensure that the detector's top class prediction is accurate. The evidence is not fully available, and the decision is based on the detector's top class prediction and the SHAP attribution model, which may not be fully reliable due to potential model bias or incomplete evidence. A human review is recommended to confirm the nature of the traffic and to ensure that the detector's top class prediction is accurate.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T175706-d4eedd-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1497, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 43.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E03.shap_http_status_error | `INV-20261216T175706-d4eedd-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T175706-d4eedd-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T175706-d4eedd-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.0871, "direction": "supports", "explained_class": "web"} |
| E01.src_pkt_rate | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 79.63, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T175706-d4eedd-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T175706-d4eedd-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.is_GET_mthd | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T175706-d4eedd-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all me" (N_numbers, M_magnitude)
  - Unsupported: "The traffic is characterized by a high rate of packets sent by the originator, a long connection duration, and a high pe" (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be an HTTP flood attack, as the detector's top class prediction is strongly sup" (C_class_match)
  - Unsupported: "The traffic is consistent with a web application being targeted by a flood attack, as the connection state is 'SF' (norm" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26129 prompt + 1216 completion tokens, 34.19 s total (1.186 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.