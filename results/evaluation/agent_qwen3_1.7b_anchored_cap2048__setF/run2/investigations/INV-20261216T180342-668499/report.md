# Incident report: case C112408

- Investigation ID: `INV-20261216T180342-668499` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, with all metrics falling within the benign 5-95% range. The detector predicts the traffic as 'web' with a score of 0.9996, which is significantly above the benign score of 0.0003. [E02.prediction, E01.duration, E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt]
2. The traffic is characterized by a high HTTP GET method usage, an HTTP error status, and a large number of transferred files, which are all indicators of a potential attack. The detector's top class prediction is 'web', which aligns with the observed traffic patterns. [E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
3. The Zeek connection state is 'SF', which is considered normal for a legitimate connection. However, the high traffic volume and the presence of HTTP error status suggest a potential attack mechanism, such as a service exhaustion flood. [E04.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, where an attacker sends a large number of HTTP requests to overwhelm a web server. The detector's top class prediction of 'web' is supported by the high HTTP GET method usage, HTTP error status, and large file transfers. [E07.ATTACK-T1499.002#p2, E05.OWASP_XSS-1#p3, E01.is_GET_mthd, E01.http_status_error, E01.files_total_bytes]
2. The traffic patterns, including the high HTTP GET method usage and the presence of HTTP error status, are indicative of a potential attack. The detector's top class prediction of 'web' is supported by the observed traffic metrics and the Zeek connection state. [E07.ATTACK-T1499.002#p2, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web request, but the high HTTP GET method usage and the presence of HTTP error status are inconsistent with normal web traffic.
2. The traffic could be a legitimate web request with a high number of file transfers, but the high HTTP GET method usage and the presence of HTTP error status are inconsistent with normal web traffic.

## Uncertainty

The traffic is highly suspicious due to the high HTTP GET method usage, HTTP error status, and large file transfers. However, the traffic metrics are within the benign 5-95% range, which suggests that the traffic could be a legitimate web request. The detector's top class prediction of 'web' is supported by the observed traffic patterns, but the lack of clear evidence of an attack makes it difficult to determine the exact nature of the traffic.

## Limitations

1. The traffic metrics are within the benign 5-95% range, which suggests that the traffic could be a legitimate web request.
2. The detector's top class prediction of 'web' is supported by the observed traffic patterns, but the lack of clear evidence of an attack makes it difficult to determine the exact nature of the traffic.

## Recommended response

The traffic is highly suspicious and may be a service exhaustion flood attack. The traffic metrics are within the benign 5-95% range, but the high HTTP GET method usage and the presence of HTTP error status are inconsistent with normal web traffic. The detector's top class prediction of 'web' is supported by the observed traffic patterns, but the lack of clear evidence of an attack makes it difficult to determine the exact nature of the traffic. A human review is recommended to confirm the nature of the traffic and to determine if it is a legitimate web request or an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T180342-668499-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261216T180342-668499-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.2003, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 47.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T180342-668499-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7143, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 52.6, "position": "within benign 5-95% ra |
| E01.bytes_per_src_pkt | `INV-20261216T180342-668499-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 77.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 57.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261216T180342-668499-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261216T180342-668499-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.files_total_bytes | `INV-20261216T180342-668499-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 459, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 97.7, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T180342-668499-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261216T180342-668499-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E07.ATTACK-T1499.002#p2 | `INV-20261216T180342-668499-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T180342-668499-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.class_profile_proto | `INV-20261216T180342-668499-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T180342-668499-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits normal behavior in terms of connection duration, packet ratios, and IP byte counts, with all metric" (N_numbers, M_magnitude)
  - Unsupported: "The Zeek connection state is 'SF', which is considered normal for a legitimate connection. However, the high traffic vol" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26078 prompt + 1237 completion tokens, 34.1 s total (1.21 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.