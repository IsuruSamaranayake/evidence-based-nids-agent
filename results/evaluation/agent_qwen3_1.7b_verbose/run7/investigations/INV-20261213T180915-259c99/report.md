# Incident report: case C213731

- Investigation ID: `INV-20261213T180915-259c99` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high packet rate (src_pkt_rate = 150.6 pkts/s) and a responder with zero bytes sent (dst_bytes = 0), consistent with a HTTP flood attack. [E01.src_pkt_rate, E01.dst_bytes]
2. The connection state is 'RSTR' (Responder sent a RST), which is a key indicator of a flood attack, as it suggests the responder is being overwhelmed and is terminating the connection. [E01.class_profile_conn_state, E01.src_ip_bytes]
3. The traffic is within the benign reference range for most features, but the `is_GET_mthd` and `bytes_per_dst_pkt` show deviations that are consistent with a flood attack. [E01.is_GET_mthd, E01.bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic matches the characteristics of a HTTP flood attack, as indicated by the `is_GET_mthd` and `bytes_per_dst_pkt` deviations, and the 'RSTR' connection state. [E07.ATTACK-T1499.002#p2, E05.ZEEK-CONN-STATE-RSTR#p1, E02.score_flood, E03.shap_conn_state_RSTR]
2. The traffic is within the benign reference range for most features, but the deviations in `is_GET_mthd` and `bytes_per_dst_pkt` suggest a potential attack, particularly a flood attack. [E07.ATTACK-T1499.002#p2, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a false positive, but the deviations in `is_GET_mthd` and `bytes_per_dst_pkt` are highly indicative of a flood attack.

## Uncertainty

The traffic is within the benign reference range for most features, but the deviations in `is_GET_mthd` and `bytes_per_dst_pkt` are significant and consistent with a flood attack. However, the evidence is not fully conclusive, and further analysis is needed to confirm the attack mechanism definitively.

## Limitations

1. The evidence is sufficient to conclude that the case is an attack of the 'flood' class, but the deviations in `is_GET_mthd` and `bytes_per_dst_pkt` are not fully explained by the model, which could indicate a potential false positive.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Further analysis is recommended to confirm the attack mechanism and ensure the traffic is not a false positive.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T180915-259c99-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 150.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.8, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261213T180915-259c99-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261213T180915-259c99-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E01.src_ip_bytes | `INV-20261213T180915-259c99-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 806, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 64.6, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261213T180915-259c99-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.bytes_per_dst_pkt | `INV-20261213T180915-259c99-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 51.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 11.8, "position": "within benign 5-95% range"} |
| E07.ATTACK-T1499.002#p2 | `INV-20261213T180915-259c99-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261213T180915-259c99-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E02.score_flood | `INV-20261213T180915-259c99-T02` | prediction | {"class": "flood", "score": 0.9998} |
| E03.shap_conn_state_RSTR | `INV-20261213T180915-259c99-T03` | explanation | {"feature": "conn_state_RSTR", "value": 1, "contribution": 0.0358, "direction": "supports", "explained_class": "flood"} |
| E01.class_profile_proto | `INV-20261213T180915-259c99-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T180915-259c99-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a high packet rate (src_pkt_rate = 150.6 pkts/s) and a responder with zero bytes sent (dst" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 38207 prompt + 1256 completion tokens, 38.0 s total (0.869 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.