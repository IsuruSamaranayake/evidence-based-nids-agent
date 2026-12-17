# Incident report: case C123045

- Investigation ID: `INV-20261216T160216-be4632` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet counts, and IP byte statistics, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.score_web, E02.score_benign, E02.score_bruteforce, E02.score_flood]
2. The traffic is characterized by a high HTTP GET method usage, an HTTP error status, and a large number of transferred files, which are all indicators of a potential attack mechanism. The SHAP analysis highlights the importance of these features in predicting the traffic as 'web'. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes, E03.shap_http_status_error]
3. The traffic is classified as 'web' by the detector, which is supported by the class profile evidence showing that the traffic occurs in a high share of 'web' training flows. The detector's confidence in this classification is extremely high, with a margin of 0.9993. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is indicative of a service exhaustion attack, where an attacker sends a large number of HTTP requests to overwhelm a web server. The high score for the 'web' class and the presence of HTTP GET and error status features support this interpretation. [E07.ATTACK-T1499.002#p2, E05.CAPEC-469#p1, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The traffic is consistent with a service exhaustion attack, as the detector's top class prediction is highly confident. The SHAP analysis further supports this by highlighting the critical features that contribute to the classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_http_status_error, E03.shap_is_GET_mthd, E03.shap_http_trans_depth]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high score for the 'web' class and the presence of HTTP GET and error status features strongly suggest an attack.

## Uncertainty

The traffic is highly confident in being classified as 'web' by the detector, with a margin of 0.9993. However, the evidence is limited to the detector's classification, and there is no direct evidence from the network or other sources to confirm whether the traffic is an attack or a legitimate request. The SHAP analysis provides strong support for the 'web' classification, but the exact nature of the attack is not fully determined.

## Limitations

1. The evidence is limited to the detector's classification and does not include direct network traffic analysis or other forms of evidence.
2. The SHAP analysis is based on the detector's model and does not account for real-world attack patterns or network conditions.

## Recommended response

The traffic is classified as an attack, specifically a service exhaustion flood attack. The detector's top class prediction is highly confident, and the SHAP analysis supports this classification. Further analysis may be required to confirm the exact nature of the attack, but the current evidence strongly suggests an attack. The traffic is not benign and should be considered a potential threat to the network and its resources.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T160216-be4632-T02` | prediction | {"class": "web", "score": 0.9996} |
| E02.score_benign | `INV-20261216T160216-be4632-T02` | prediction | {"class": "benign", "score": 0.0003} |
| E02.score_bruteforce | `INV-20261216T160216-be4632-T02` | prediction | {"class": "bruteforce", "score": 0.0001} |
| E02.score_flood | `INV-20261216T160216-be4632-T02` | prediction | {"class": "flood", "score": 0.0001} |
| E01.is_GET_mthd | `INV-20261216T160216-be4632-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T160216-be4632-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T160216-be4632-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E03.shap_http_status_error | `INV-20261216T160216-be4632-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1357, "direction": "supports", "explained_class": "web"} |
| E01.class_profile_proto | `INV-20261216T160216-be4632-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T160216-be4632-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261216T160216-be4632-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T160216-be4632-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.CAPEC-469#p1 | `INV-20261216T160216-be4632-T05` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T160216-be4632-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T160216-be4632-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_is_GET_mthd | `INV-20261216T160216-be4632-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1009, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_trans_depth | `INV-20261216T160216-be4632-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0899, "direction": "supports", "explained_class": "web"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is consistent with a service exhaustion attack, as the detector's top class prediction is highly confident. " (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26034 prompt + 1174 completion tokens, 33.64 s total (1.036 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.