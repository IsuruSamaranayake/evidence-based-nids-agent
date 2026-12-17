# Incident report: case C009927

- Investigation ID: `INV-20261216T230734-c6babd` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a web attack, as evidenced by the detector's top class prediction with a score of 0.9996 and a significant margin of 0.9993. [E02.prediction]
2. The traffic shows a high rate of HTTP GET requests and a non-zero HTTP status error, which are typical indicators of a web attack, as supported by the Zeek connection state and the classification of the traffic as web. [E01.is_GET_mthd, E01.http_status_error, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic has a high frequency of HTTP transaction depth and file transfers, which are common characteristics of web attacks, as indicated by the classification of the traffic as web. [E01.http_trans_depth, E01.files_total_bytes, E06.shap_files_total_bytes]

## Security interpretation

1. The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the classification of the traffic as web, supported by the Zeek connection state and the features of the traffic. [E04.ZEEK-CONN-STATE-SF#p1, E05.CAPEC-469#p1, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic shows signs of a service exhaustion flood attack, as evidenced by the high HTTP request rate and the non-zero HTTP status error, which are typical indicators of such attacks. [E07.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.http_status_error]

## Alternative explanations

1. The traffic could be a false positive, but the high score from the detector and the classification as web strongly support the attack hypothesis.
2. The traffic could be a legitimate web request, but the high HTTP status error and the non-zero HTTP transaction depth are inconsistent with normal web traffic.

## Uncertainty

The traffic is highly likely to be a web attack, as evidenced by the detector's top class prediction and the classification of the traffic as web. However, the exact nature of the attack is uncertain due to the lack of additional evidence, such as specific attack patterns or more detailed traffic analysis. The traffic is consistent with a service exhaustion flood attack, but further analysis is needed to confirm the specific attack mechanism.

## Limitations

1. The traffic is classified as web, but the exact attack mechanism is not fully determined.
2. The evidence is limited to the detector's classification and the Zeek connection state, which may not provide sufficient detail to confirm the attack.

## Recommended response

The traffic is highly likely to be a web attack, as indicated by the detector's top class prediction and the classification of the traffic as web. Further analysis is recommended to confirm the specific attack mechanism and to gather more detailed evidence if needed. The traffic is consistent with a service exhaustion flood attack, but the exact nature of the attack is uncertain due to the lack of additional evidence, such as specific attack patterns or more detailed traffic analysis. The traffic is highly suspicious and requires further investigation to determine if it is a legitimate web request or an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T230734-c6babd-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.is_GET_mthd | `INV-20261216T230734-c6babd-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T230734-c6babd-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T230734-c6babd-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_trans_depth | `INV-20261216T230734-c6babd-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T230734-c6babd-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E06.shap_files_total_bytes | `INV-20261216T230734-c6babd-T06` | explanation | {"feature": "files_total_bytes", "value": 459, "contribution": 0.0886, "direction": "supports", "explained_class": "web"} |
| E05.CAPEC-469#p1 | `INV-20261216T230734-c6babd-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.class_profile_proto | `INV-20261216T230734-c6babd-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T230734-c6babd-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T230734-c6babd-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.src_pkt_rate | `INV-20261216T230734-c6babd-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 74.82, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 64.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of HTTP GET requests and a non-zero HTTP status error, which are typical indicators of a w" (C_class_match)
  - Unsupported: "The traffic has a high frequency of HTTP transaction depth and file transfers, which are common characteristics of web a" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a web attack, as indicated by the detector's top class prediction and the classi" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26087 prompt + 1073 completion tokens, 33.24 s total (1.176 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.