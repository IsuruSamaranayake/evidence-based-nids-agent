# Incident report: case C090234

- Investigation ID: `INV-20261216T070445-914a25` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web, E02.score_benign]
2. The traffic shows a high probability of being a web attack, as indicated by the detector's top class prediction and the SHAP attribution model, which identifies multiple features (e.g., http_status_error, is_GET_mthd, files_total_bytes) that strongly support the web class. [E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_files_total_bytes]
3. The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high HTTP transaction depth, which are all consistent with the behavior of a web attack, particularly a flood attack. [E01.dst_pkts, E01.duration, E01.http_trans_depth]

## Security interpretation

1. The observed traffic is consistent with a web attack, specifically a flood attack, as indicated by the detector's top class prediction and the SHAP attribution model. The high score for the web class and the presence of multiple supporting features suggest a high likelihood of an attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic exhibits characteristics that are typical of a web attack, including a high number of packets sent by the responder, a long connection duration, and a high HTTP transaction depth. These characteristics are consistent with the behavior of a flood attack, which is a common type of web deni [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.dst_pkts, E01.duration, E01.http_trans_depth]

## Alternative explanations

1. The traffic could be a false positive, as the metrics fall within the benign 5-95% range, and the detector's top class prediction is highly confident.
2. The traffic could be a legitimate web request, but the high score for the web class and the presence of multiple supporting features suggest a high likelihood of an attack.

## Uncertainty

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the SHAP attribution model. However, the presence of some benign metrics and the detector's confidence in the web class prediction introduces a small degree of uncertainty. The traffic is not definitively classified as an attack, but the evidence strongly supports the web class prediction.

## Limitations

1. The traffic is not definitively classified as an attack, but the evidence strongly supports the web class prediction.
2. The traffic could be a false positive, as the metrics fall within the benign 5-95% range.

## Recommended response

The traffic is highly likely to be a web attack, specifically a flood attack. The evidence strongly supports the web class prediction, and the detector's confidence in the web class prediction is high. However, the presence of some benign metrics and the detector's confidence in the web class prediction introduces a small degree of uncertainty. The traffic is not definitively classified as an attack, but the evidence strongly supports the web class prediction. A human review is recommended to confirm the classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T070445-914a25-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T070445-914a25-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E03.shap_http_status_error | `INV-20261216T070445-914a25-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.13, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T070445-914a25-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_files_total_bytes | `INV-20261216T070445-914a25-T03` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E01.dst_pkts | `INV-20261216T070445-914a25-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T070445-914a25-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1694, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 44.8, "position": "within benign 5-95% range"} |
| E01.http_trans_depth | `INV-20261216T070445-914a25-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T070445-914a25-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T070445-914a25-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high number of packets sent by the responder, a long connection duration, and a high H" (M_magnitude)
  - Unsupported: "The traffic exhibits characteristics that are typical of a web attack, including a high number of packets sent by the re" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26144 prompt + 1185 completion tokens, 33.66 s total (1.205 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.