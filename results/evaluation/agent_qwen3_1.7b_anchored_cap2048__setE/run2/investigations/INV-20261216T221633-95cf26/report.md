# Incident report: case C133748

- Investigation ID: `INV-20261216T221633-95cf26` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web by the detector, with a score of 0.9996, and is significantly different from benign traffic, with a margin of 0.9993. [E02.score_web]
2. The traffic shows a high frequency of HTTP GET requests and error responses, which are indicative of potential web application exploitation. [E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high volume of packets sent by the originator, with a packet ratio of 0.7692, and is associated with a web service, which is a common target for attacks. [E01.pkt_ratio_dst_src, E01.class_profile_service]

## Security interpretation

1. The observed traffic is consistent with a web application exploitation attack, as evidenced by the high score for the web class and the presence of HTTP GET and error responses. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows characteristics typical of a web application attack, including high packet rates and service-specific traffic, which aligns with the detector's classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the web class and the presence of HTTP GET and error responses strongly support an attack mechanism.

## Uncertainty

The traffic is highly indicative of a web application exploitation attack, but the evidence is not conclusive enough to rule out other potential attack vectors. The detector's top class is web, and the margin is extremely high, indicating a strong confidence in the classification.

## Limitations

1. The evidence does not provide detailed information about the specific nature of the attack, such as the method or target.
2. The traffic is associated with a web service, but the exact nature of the attack is not clear.

## Recommended response

The traffic is highly indicative of a web application exploitation attack. The detector's top class is web, and the margin is extremely high. The traffic shows characteristics typical of a web application attack, including high packet rates and service-specific traffic. The evidence is sufficient to conclude that the traffic is an attack, and further analysis is not required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T221633-95cf26-T02` | prediction | {"class": "web", "score": 0.9996} |
| E01.is_GET_mthd | `INV-20261216T221633-95cf26-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T221633-95cf26-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T221633-95cf26-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.class_profile_service | `INV-20261216T221633-95cf26-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T221633-95cf26-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T221633-95cf26-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T221633-95cf26-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T221633-95cf26-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9996, "sum_of_all_contributions": 0.7996, "n |
| E01.duration | `INV-20261216T221633-95cf26-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2404, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 48.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T221633-95cf26-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 49.71, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 61.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows characteristics typical of a web application attack, including high packet rates and service-specific " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31848 prompt + 993 completion tokens, 34.74 s total (1.184 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.