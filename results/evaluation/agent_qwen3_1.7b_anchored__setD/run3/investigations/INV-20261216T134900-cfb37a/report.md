# Incident report: case C077225

- Investigation ID: `INV-20261216T134900-cfb37a` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the detector identifying it as a web class with a 99.96% confidence score. [E02.score_web]
2. The traffic shows a high rate of HTTP GET requests and an error status, which are typical characteristics of a web attack. [E01.is_GET_mthd, E01.http_status_error]
3. The detector's top class is web, with a margin of 0.9993, indicating a strong confidence in the classification. [E02.score_web, E02.score_benign]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the presence of HTTP GET requests with an error status. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]
2. The traffic shows a high level of normal behavior for HTTP services, with the detector's confidence in the web class being extremely high. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.bytes_per_src_pkt, E01.src_pkts]

## Alternative explanations

1. The traffic could be a legitimate web request, but the detector's confidence in the web class is extremely high, indicating a strong likelihood of an attack.

## Uncertainty

The traffic shows a high level of normal behavior for HTTP services, but the detector's confidence in the web class is extremely high, making it difficult to determine if the traffic is a legitimate web request or an attack. The evidence is consistent with an attack, but there is no definitive evidence to confirm the exact nature of the attack.

## Limitations

1. The evidence is consistent with an attack, but there is no definitive evidence to confirm the exact nature of the attack.
2. The detector's confidence in the web class is extremely high, but the evidence is not sufficient to determine if the traffic is a legitimate web request or an attack.

## Recommended response

The traffic is classified as an attack, with the detector's top class being web. The evidence is consistent with an attack, but there is no definitive evidence to confirm the exact nature of the attack. A human review is recommended to confirm the classification and determine the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T134900-cfb37a-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T134900-cfb37a-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T134900-cfb37a-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E02.score_benign | `INV-20261216T134900-cfb37a-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T134900-cfb37a-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T134900-cfb37a-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T134900-cfb37a-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1363, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T134900-cfb37a-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T134900-cfb37a-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0898, "direction": "supports", "explained_class": "web"} |
| E01.duration | `INV-20261216T134900-cfb37a-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2443, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261216T134900-cfb37a-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 77.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T134900-cfb37a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the presen" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26028 prompt + 939 completion tokens, 32.19 s total (1.191 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.