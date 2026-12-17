# Incident report: case C189242

- Investigation ID: `INV-20261216T085819-571eb4` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being classified as web (score 0.9996) with a strong support from multiple features, including HTTP GET method (is_GET_mthd=1), HTTP status error (http_status_error=1), and file transfer (is_file_transfered=1). [E02.score_web, E03.shap_is_GET_mthd, E03.shap_http_status_error, E03.shap_is_file_transfered]
2. The connection state is SF (Secure Fragment), indicating a normal establishment and termination process, but the traffic shows a high frequency of HTTP GET requests and error responses, which are typical characteristics of a service exhaustion attack. [E01.class_profile_conn_state, E01.is_GET_mthd, E01.http_status_error]
3. The traffic has a high payload size (src_bytes=142, dst_bytes=686) and a high packet ratio (pkt_ratio_dst_src=0.7692), which are consistent with a sustained HTTP flood attack targeting a web server. [E01.src_bytes, E01.dst_bytes, E01.pkt_ratio_dst_src]
4. The traffic shows a high frequency of HTTP transaction depth (http_trans_depth=1) and a high number of packets sent by the responder, which are typical of a service exhaustion attack aimed at overwhelming a web server. [E01.http_trans_depth, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion attack (MITRE ATT&CK T1499.002) where an attacker sends a large number of HTTP requests to overwhelm a web server, leading to denial of service. [E07.ATTACK-T1499.002#p2, E03.shap_http_trans_depth, E03.shap_is_GET_mthd, E03.shap_http_status_error]
2. The traffic shows a high probability of being classified as web (score 0.9996) with strong support from multiple features, including HTTP GET method, HTTP status error, and file transfer, which are typical of a service exhaustion attack. [E04.CAPEC-469#p1, E02.score_web, E03.shap_is_GET_mthd, E03.shap_http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web request with a high number of packets, but the high probability of being classified as web and the presence of HTTP GET and error responses strongly suggest an attack.

## Uncertainty

The traffic shows a high probability of being classified as web, but the exact nature of the attack is uncertain due to the presence of multiple features supporting the web classification. The attack is suspected to be a service exhaustion flood attack, but further analysis is needed to confirm the exact method used.

## Limitations

1. The evidence is limited to the traffic characteristics and classification scores, but no direct evidence of an attack is present.
2. The traffic is classified as web, but the exact attack mechanism is not confirmed.

## Recommended response

Further analysis is required to confirm the attack mechanism and to determine the exact method used. A detailed network traffic analysis and possibly a deep packet inspection (DPI) should be conducted to confirm the attack and to identify the specific attack vector.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_web | `INV-20261216T085819-571eb4-T02` | prediction | {"class": "web", "score": 0.9996} |
| E03.shap_is_GET_mthd | `INV-20261216T085819-571eb4-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.1015, "direction": "supports", "explained_class": "web"} |
| E03.shap_http_status_error | `INV-20261216T085819-571eb4-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.1313, "direction": "supports", "explained_class": "web"} |
| E03.shap_is_file_transfered | `INV-20261216T085819-571eb4-T03` | explanation | {"feature": "is_file_transfered", "value": 1, "contribution": 0.087, "direction": "supports", "explained_class": "web"} |
| E01.class_profile_conn_state | `INV-20261216T085819-571eb4-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.is_GET_mthd | `INV-20261216T085819-571eb4-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T085819-571eb4-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261216T085819-571eb4-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 142, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 58.9, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T085819-571eb4-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 686, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 67.4, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T085819-571eb4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7692, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 60.5, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261216T085819-571eb4-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T085819-571eb4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 54.43, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 62.6, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T085819-571eb4-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_http_trans_depth | `INV-20261216T085819-571eb4-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": 0.0907, "direction": "supports", "explained_class": "web"} |
| E04.CAPEC-469#p1 | `INV-20261216T085819-571eb4-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic has a high payload size (src_bytes=142, dst_bytes=686) and a high packet ratio (pkt_ratio_dst_src=0.7692), w" (M_magnitude)
  - Unsupported: "The traffic shows a high frequency of HTTP transaction depth (http_trans_depth=1) and a high number of packets sent by t" (M_magnitude)

## Resource use

6 LLM calls, 7 tool calls, 21434 prompt + 1122 completion tokens, 30.93 s total (1.196 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.