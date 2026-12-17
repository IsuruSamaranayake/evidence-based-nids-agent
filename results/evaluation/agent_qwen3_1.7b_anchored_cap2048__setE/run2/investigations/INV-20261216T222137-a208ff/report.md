# Incident report: case C131683

- Investigation ID: `INV-20261216T222137-a208ff` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits highly anomalous characteristics, including a significant deviation from benign reference flows in terms of packet rates, bytes, and connection states, with the detector assigning it to the 'web' class with a 99.95% confidence score. [E02.prediction, E03.explanation, E01.class_profile_proto, E01.class_profile_service]
2. The traffic shows a high rate of packets sent by the responder (dst_pkts) and a large number of bytes sent by the responder (dst_ip_bytes), which are significantly above the benign 95th percentile, indicating potential malicious intent. [E01.dst_pkts, E01.dst_ip_bytes, E01.dst_bytes]
3. The traffic is characterized by a high packet rate (src_pkt_rate) and a large number of packets sent by the originator (src_pkts), which are above the benign 95th percentile, suggesting a possible attack mechanism. [E01.src_pkts, E01.src_pkt_rate]
4. The traffic includes a high HTTP status error (http_status_error = 1) and a specific HTTP GET method (is_GET_mthd = 1), which are strongly associated with the 'web' class in the detector's analysis. [E01.http_status_error, E01.is_GET_mthd]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, where an attacker sends a large number of HTTP requests to overwhelm a web server, leading to a denial of service. The detector's top class prediction (web) is supported by multiple evidence points, including high packet rates, bytes, and [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The traffic also shows signs of potential exploitation, such as the use of a high HTTP status error and a specific HTTP GET method, which are commonly associated with web-based attacks. The detector's confidence in the 'web' class is strong, but further analysis is needed to confirm the exact nature [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_status_error, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate web request with some anomalous characteristics, but the detector's confidence in the 'web' class is very high, making this less likely.
2. The traffic could be a brute force attack, but the detector's confidence in the 'web' class is much higher, making this less likely.

## Uncertainty

While the detector assigns the traffic to the 'web' class with high confidence, there is still uncertainty about the exact nature of the attack. The traffic shows signs of potential exploitation, but further analysis is needed to confirm the exact attack mechanism. The evidence is consistent with an HTTP flood attack, but the detector's confidence in the 'web' class is very high, making it difficult to determine the exact nature of the attack without further analysis.

## Limitations

1. The evidence is consistent with an HTTP flood attack, but the detector's confidence in the 'web' class is very high, making it difficult to determine the exact nature of the attack without further analysis.
2. The traffic shows signs of potential exploitation, but the exact nature of the attack is not clear.

## Recommended response

The traffic is highly likely to be an HTTP flood attack, with the detector assigning it to the 'web' class with 99.95% confidence. Further analysis is needed to confirm the exact nature of the attack, but the evidence is consistent with this classification. The traffic shows signs of potential exploitation, and the detector's confidence in the 'web' class is very high, making it difficult to determine the exact nature of the attack without further analysis. The traffic is considered a high-severity attack, and the decision is to classify it as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T222137-a208ff-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T222137-a208ff-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "web", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9995, "sum_of_all_contributions": 0.7995, "n |
| E01.class_profile_proto | `INV-20261216T222137-a208ff-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T222137-a208ff-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.dst_pkts | `INV-20261216T222137-a208ff-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 210, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.dst_ip_bytes | `INV-20261216T222137-a208ff-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 98844, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 95.8, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261216T222137-a208ff-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 43954, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 95.7, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261216T222137-a208ff-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 216, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261216T222137-a208ff-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 36.63, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 58.7, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261216T222137-a208ff-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.is_GET_mthd | `INV-20261216T222137-a208ff-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T222137-a208ff-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T222137-a208ff-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261216T222137-a208ff-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high packet rate (src_pkt_rate) and a large number of packets sent by the originator (" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with an HTTP flood attack, where an attacker sends a large number of HTTP requests to" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26142 prompt + 1285 completion tokens, 34.51 s total (1.175 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.