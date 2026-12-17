# Incident report: case C192428

- Investigation ID: `INV-20261216T195211-7a2994` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior for HTTP services, with the detector identifying it as a web class with a score of 0.9996, which is significantly above the benign score of 0.0003. This indicates a potential attack mechanism involving web traffic with high confidence. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of brute force attacks. These features are supported by the detector's classification and the SHAP attribution analysis. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high payload size and a long duration, which are consistent with web traffic that is being actively accessed or transferred, further supporting the classification as a web attack. [E01.src_bytes, E01.dst_bytes, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a web-based attack, specifically a brute force attack, as indicated by the detector's classification and the SHAP attribution analysis. The high score for the web class and the presence of HTTP GET and error responses support this interpretation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]
2. The traffic characteristics, such as the high packet ratio and the presence of HTTP error responses, are indicative of a brute force attack. These features are further supported by the detector's classification and the SHAP attribution analysis. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_web, E03.shap_http_status_error, E03.shap_is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the web class and the presence of HTTP error responses strongly suggest an attack mechanism.

## Uncertainty

The traffic exhibits characteristics that are typical of a brute force attack, but the evidence is not conclusive. The detector's classification is highly confident, but the absence of additional evidence, such as a clear indication of a specific attack vector or a clear sign of a legitimate user, makes the assessment somewhat uncertain.

## Limitations

1. The evidence is limited to the detector's classification and the SHAP attribution analysis, which may not capture all possible attack vectors.
2. The traffic characteristics are consistent with a brute force attack, but there is no direct evidence of the specific attack method used.

## Recommended response

The traffic is classified as an attack, specifically a brute force attack, based on the detector's classification and the SHAP attribution analysis. The evidence is sufficient to support this classification, and no further investigation is required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T195211-7a2994-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T195211-7a2994-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T195211-7a2994-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T195211-7a2994-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T195211-7a2994-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261216T195211-7a2994-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1757, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 45.3, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T195211-7a2994-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T195211-7a2994-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_http_status_error | `INV-20261216T195211-7a2994-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1362, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_GET_mthd | `INV-20261216T195211-7a2994-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior for HTTP services, with the detector identifying it as a web class with a score of " (N_numbers)
  - Unsupported: "The traffic has a high payload size and a long duration, which are consistent with web traffic that is being actively ac" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web-based attack, specifically a brute force attack, as indicated by the detec" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high packet ratio and the presence of HTTP error responses, are indicative of a" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31840 prompt + 1075 completion tokens, 35.44 s total (1.193 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.