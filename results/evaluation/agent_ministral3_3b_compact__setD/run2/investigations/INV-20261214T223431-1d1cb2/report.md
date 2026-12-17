# Incident report: case C096189

- Investigation ID: `INV-20261214T223431-1d1cb2` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state), indicating an unusual rejection pattern. [E01.benign_share_conn_state]
2. The packet rate (`src_pkt_rate = 46230.0 packets per second`) exceeds the benign 95th percentile range (0.1212–1182.0 packets per second) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The flow’s `dst_port = 123` aligns with common flood targets (e.g., DNS) and is rare in benign flows (occurs in only 0.0031 of benign reference flows) (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The detector’s SHAP analysis highlights `src_pkt_rate` and `bytes_per_src_pkt` as dominant features supporting the flood classification (E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt). [E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]

## Security interpretation

1. The observed traffic pattern strongly resembles **Direct Network Floods** (MITRE ATT&CK T1498.001), where adversaries overwhelm a target with high-volume, low-payload traffic to cause a denial-of-service. [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.src_bytes, E01.dst_bytes]
2. The connection rejection (`conn_state= [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]

## Alternative explanations

1. The benign protocol share (`proto=
2. tcp

## Uncertainty

The decision is highly confident (98.1% detector score), but the benign protocol share (`proto=

## Limitations

1. The lack of HTTP activity (E01.http_trans_depth) and minimal payload bytes (E01.src_bytes = 0) could be misinterpreted as benign if the flow were unrelated to network services, but the extreme packet rate and connection rejection strongly override this.

## Recommended response

Implement rate-limiting or traffic shaping for UDP port 123 to mitigate potential DoS risks, and conduct further forensic analysis to determine if this was a targeted flood attack or an unrelated high-volume event.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T223431-1d1cb2-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T223431-1d1cb2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 46230.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T223431-1d1cb2-T01` | class_profile | {"field": "dst_port", "observed": 123, "share_of_training_flows_by_class": {"benign": 0.0031, "bruteforce": 0.0004, "flood": 0.051, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 34 |
| E03.shap_src_pkt_rate | `INV-20261214T223431-1d1cb2-T03` | explanation | {"feature": "src_pkt_rate", "value": 46230.0, "contribution": 0.047, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T223431-1d1cb2-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0935, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T223431-1d1cb2-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_bytes | `INV-20261214T223431-1d1cb2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T223431-1d1cb2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T223431-1d1cb2-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15197 prompt + 1330 completion tokens, 33.96 s total (0.411 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.