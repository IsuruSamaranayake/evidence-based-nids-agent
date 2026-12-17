# Incident report: case C120509

- Investigation ID: `INV-20261214T232501-566b87` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTR' (responder sent a RST) indicates an abrupt termination, which is atypical for benign TCP HTTP flows (only 0.0237 share in benign reference flows, E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The high packet rate (192 packets per second) exceeds the benign median (11.45 packets/sec) and is within the benign 5-95% range (0.1212–1182.0), but the combination of rapid GET requests and low response bytes (dst_bytes=0) suggests an aggressive attack pattern. [E01.src_pkt_rate, E01.dst_bytes]
3. The detector’s SHAP analysis highlights `is_GET_mthd=1` (HTTP GET request) and `src_ip_bytes=810` as strong contributors to the flood classification, with contributions of 0.0683 and 0.0346 respectively (E03.shap_is_GET_mthd, E03.shap_src_ip_bytes). [E03.shap_is_GET_mthd, E03.shap_src_ip_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood), where an adversary sends a high volume of HTTP requests to overwhelm a server’s resources (E04.ATTACK-T1499.002#p2). [E04.ATTACK-T1499.002#p2, E01.src_pkt_rate, E01.is_GET_mthd]
2. The abrupt connection termination (`conn_state= [E05.ZEEK-CONN-STATE-RSTR#p1, E01.src_pkt_rate, E01.dst_bytes, E01.history_flags]

## Alternative explanations

1. The `conn_state=
2. p1

## Uncertainty

The decision is highly confident (detector score 0.9999), but the benign flow share for `conn_state=

## Limitations

1. The benign reference flow share for `conn_state=
2. p1

## Recommended response

Immediate mitigation is recommended, such as rate-limiting HTTP traffic or deploying a web application firewall to block excessive requests, given the high likelihood of a flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T232501-566b87-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTR", "share_of_benign_reference_flows": 0.0237} |
| E01.src_pkt_rate | `INV-20261214T232501-566b87-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 192.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 76.4, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T232501-566b87-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E03.shap_is_GET_mthd | `INV-20261214T232501-566b87-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0683, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261214T232501-566b87-T03` | explanation | {"feature": "src_ip_bytes", "value": 810, "contribution": 0.0346, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T232501-566b87-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.is_GET_mthd | `INV-20261214T232501-566b87-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T232501-566b87-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.history_flags | `INV-20261214T232501-566b87-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_h", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15246 prompt + 1289 completion tokens, 33.74 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.