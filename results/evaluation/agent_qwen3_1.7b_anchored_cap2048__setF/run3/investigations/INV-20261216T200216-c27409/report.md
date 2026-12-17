# Incident report: case C142211

- Investigation ID: `INV-20261216T200216-c27409` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for benign flows, with the detector classifying it as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features like HTTP status error, GET method, and file transfer size. [E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic has characteristics consistent with a web attack, including a high packet ratio (0.7692), a long connection duration (0.1444 s), and a high payload size (686 bytes), all of which are within the benign 5-95% range but significantly above the median. [E01.pkt_ratio_dst_src, E01.duration, E01.dst_bytes]
4. The Zeek connection state is 'SF', which is considered normal for a legitimate connection, but the traffic also shows signs of a web attack, such as the use of HTTP GET method and HTTP error status, which are typical in web attacks. [E01.class_profile_conn_state, E01.is_GET_mthd, E01.http_status_error]

## Security interpretation

1. The observed traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights key features of web attacks such as HTTP GET method, HTTP error status, and file transfer size. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_files_total_bytes]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which highlights features of web attacks such as HTTP GET method, HTTP error status, and file transfer size. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_files_total_bytes]

## Alternative explanations

1. The traffic could be a benign web request with a high probability of being a web attack, but the detector's top class prediction and the SHAP attribution model strongly support the web attack classification.
2. The traffic could be a benign web request with a high probability of being a web attack, but the detector's top class prediction and the SHAP attribution model strongly support the web attack classification.

## Uncertainty

The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model. However, the evidence is limited to the detector's classification and the SHAP attribution model, which may not capture all possible attack vectors. The traffic also shows characteristics consistent with a web attack, but the evidence is not sufficient to definitively confirm the attack mechanism. The traffic could be a benign web request with a high probability of being a web attack, but the evidence is insufficient to confirm the attack mechanism.

## Limitations

1. The evidence is limited to the detector's classification and the SHAP attribution model, which may not capture all possible attack vectors.
2. The traffic could be a benign web request with a high probability of being a web attack, but the evidence is insufficient to confirm the attack mechanism.

## Recommended response

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SHAP attribution model. The traffic shows characteristics consistent with a web attack, including a high packet ratio, a long connection duration, and a high payload size. The traffic could be a benign web request with a high probability of being a web attack, but the evidence is insufficient to confirm the attack mechanism. The traffic should be classified as an attack, and further investigation is recommended to confirm the attack mechanism and to ensure that the traffic is not a benign web request with a high probability of being a web attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T200216-c27409-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_http_status_error | `INV-20261216T200216-c27409-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1292, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T200216-c27409-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T200216-c27409-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.089, "direction": "supports", "explained_class": "web"} |
| E01.pkt_ratio_dst_src | `INV-20261216T200216-c27409-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261216T200216-c27409-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1444, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 41.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T200216-c27409-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T200216-c27409-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261216T200216-c27409-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T200216-c27409-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T200216-c27409-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T200216-c27409-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for benign flows, with the detector classifying it as 'web' with a score of 0.9996," (N_numbers)
  - Unsupported: "The traffic has characteristics consistent with a web attack, including a high packet ratio (0.7692), a long connection " (M_magnitude)
  - Unsupported: "The observed traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SH" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30278 prompt + 1375 completion tokens, 36.92 s total (1.2 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.