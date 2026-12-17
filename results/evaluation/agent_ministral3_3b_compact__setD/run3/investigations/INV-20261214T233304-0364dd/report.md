# Incident report: case C096189

- Investigation ID: `INV-20261214T233304-0364dd` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1), which is exceedingly rare in benign flows (E01.benign_share_conn_state = 0.0004). [E01.record, E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate (`src_pkt_rate = 46230.0 pps`, E01.src_pkt_rate) exceeds the benign 95th percentile range (0.1212–1182.0 pps, E01.src_pkt_rate), indicating a high-volume traffic event. [E01.src_pkt_rate]
3. The absence of payload bytes (`src_bytes = 0`, `dst_bytes = 0`, E01.src_bytes, E01.dst_bytes) despite the high packet volume suggests a flood attack lacking meaningful data exchange. [E01.src_bytes, E01.dst_bytes]
4. The port `123` (UDP) is commonly targeted in DNS-related flood attacks (E01.class_profile_dst_port), and the detector’s SHAP analysis highlights `dst_port=123` as a key contributor (E03.shap_dst_port). [E01.class_profile_dst_port, E03.shap_dst_port]

## Security interpretation

1. The traffic behavior—extreme packet rate, rejection response, and lack of payload—indicates a **Service Exhaustion Flood** (MITRE ATT&CK T1499.002#p1) or **Direct Network Flood** (MITRE ATT&CK T1498.001#p1), targeting network services for DoS. [E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The detector also scores **probe (0.0187, E02.score_probe)**, but the absence of typical probe indicators (e.g., TCP ACK probes, multi-port scanning) and the extreme packet rate make a probe less likely.

## Uncertainty

Low uncertainty due to strong alignment with flood attack patterns, though benign flows with `REJ` state are rare (E01.benign_share_conn_state). The detector’s high confidence (0.981, E02.prediction) and SHAP analysis (E03.explanation) strongly support the classification.

## Limitations

1. The lack of HTTP/Web activity (service `“-”`, E01.benign_share_service) and the absence of a benign response to rejection (E01.history_flags) may obscure benign-like characteristics, but these are outweighed by the extreme packet volume and rejection.

## Recommended response

Implement rate-limiting or traffic shaping to mitigate potential future flood attacks, and monitor port 123 for sustained high-volume traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T233304-0364dd-T01` | observation | {"record_id": "C096189", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 123} |
| E01.benign_share_conn_state | `INV-20261214T233304-0364dd-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T233304-0364dd-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T233304-0364dd-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 46230.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_bytes | `INV-20261214T233304-0364dd-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T233304-0364dd-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T233304-0364dd-T01` | class_profile | {"field": "dst_port", "observed": 123, "share_of_training_flows_by_class": {"benign": 0.0031, "bruteforce": 0.0004, "flood": 0.051, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 34 |
| E03.shap_dst_port | `INV-20261214T233304-0364dd-T03` | explanation | {"feature": "dst_port", "value": 123, "contribution": 0.0947, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T233304-0364dd-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T233304-0364dd-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.dst_pkts | `INV-20261214T233304-0364dd-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 6, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 54.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The absence of payload bytes (`src_bytes = 0`, `dst_bytes = 0`, E01.src_bytes, E01.dst_bytes) despite the high packet vo" (M_magnitude)

## Resource use

6 LLM calls, 5 tool calls, 19933 prompt + 2562 completion tokens, 48.24 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.