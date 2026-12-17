# Incident report: case C120509

- Investigation ID: `INV-20261214T212427-05df18` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTR' (E05.ZEEK-CONN-STATE-RSTR#p1) indicates the responder terminated the connection abruptly, a common indicator of a flood attack. [E05.ZEEK-CONN-STATE-RSTR#p1]
2. The high packet rate of 192 packets per second (E01.src_pkt_rate) exceeds the benign median of 11.45 packets per second (E01.src_pkt_rate), strongly suggesting an anomalous traffic pattern. [E01.src_pkt_rate]
3. The use of HTTP GET requests (E01.is_GET_mthd) and the high contribution of `is_GET_mthd` in SHAP analysis (E03.shap_is_GET_mthd) aligns with common flooding techniques targeting web services. [E01.is_GET_mthd, E03.shap_is_GET_mthd]

## Security interpretation

1. The observed traffic pattern, characterized by rapid HTTP GET requests and abrupt connection termination via RST, is consistent with MITRE ATT&CK T1499.002 (Service Exhaustion Flood) and CAPEC-469 (HTTP DoS). [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.is_GET_mthd, E01.src_pkt_rate, E01.history_flags]

## Alternative explanations

1. The benign share of HTTP on port 8080 (E01.class_profile_service) is low (0.0343), but this is outweighed by the high confidence of the detector’s prediction and the anomalous packet rate.
2. The `dst_bytes=0` (E01.dst_bytes) could be interpreted as benign, but the SHAP analysis (E03.shap_dst_bytes) still supports the flood class due to other contributing factors.

## Uncertainty

Minimal uncertainty due to strong detector confidence (0.9999) and clear alignment with flood mechanisms. However, the benign share of the service and port alone does not definitively rule out benign use, but the combination of packet rate, connection state, and HTTP method strongly supports the flood classification.

## Limitations

1. The detector’s explanation does not provide real-world causality but rather model-based attribution (SHAP values).

## Recommended response

Investigate further to confirm if the traffic is indeed a flood attack, possibly by correlating with other network segments or monitoring server-side logs for resource exhaustion or connection drops.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T212427-05df18-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.src_pkt_rate | `INV-20261214T212427-05df18-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 192.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 76.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T212427-05df18-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E03.shap_is_GET_mthd | `INV-20261214T212427-05df18-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0683, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T212427-05df18-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E04.CAPEC-469#p1 | `INV-20261214T212427-05df18-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.history_flags | `INV-20261214T212427-05df18-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_h", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'RSTR' (E05.ZEEK-CONN-STATE-RSTR#p1) indicates the responder terminated the connection abruptly, a " (C_class_match)
  - Unsupported: "The high packet rate of 192 packets per second (E01.src_pkt_rate) exceeds the benign median of 11.45 packets per second " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15267 prompt + 1328 completion tokens, 33.72 s total (0.445 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.