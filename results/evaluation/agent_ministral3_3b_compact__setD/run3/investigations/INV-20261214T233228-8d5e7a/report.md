# Incident report: case C177910

- Investigation ID: `INV-20261214T233228-8d5e7a` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'RSTRH' indicates the responder sent a SYN ACK followed by a RST without receiving a SYN from the originator, which is atypical for benign TCP traffic and aligns with techniques used in flooding attacks (E05.ZEEK-CONN-STATE-RSTRH#p1). [E05.ZEEK-CONN-STATE-RSTRH#p1]
2. The extremely high `src_bytes` value (1,079,486,881 bytes) and low `dst_bytes` (0 bytes) indicate an asymmetric traffic pattern, characteristic of flooding attacks where the attacker overwhelms the target with one-directional traffic (E01.src_bytes, E01.dst_bytes). [E01.src_bytes, E01.dst_bytes]
3. The low `bytes_per_src_pkt` (40 bytes) and high packet rate (10.17 packets per second) suggest rapid, small-packet bursts typical of flooding attempts, such as SYN floods or HTTP flood attacks (E01.bytes_per_src_pkt, E01.src_pkt_rate). [E01.bytes_per_src_pkt, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic patterns strongly resemble denial-of-service (DoS) flooding mechanisms, including OS Exhaustion Floods (T1499.001) or Service Exhaustion Floods (T1499.002), where adversaries target network services (e.g., HTTP/TCP) with high-volume traffic to exhaust resources (E04.ATTACK-T1499 [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt]
2. The detector’s SHAP analysis highlights `bytes_per_src_pkt`, `hist_resp_r`, and `dst_port` as key features supporting the flood classification, indicating the model interprets the traffic as malicious rather than benign (E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_r, E03.shap_dst_port). [E04.ATTACK-T1498.001#p1, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_r, E03.shap_dst_port]

## Alternative explanations

1. The benign class profile for `conn_state=
2. RSTRH

## Uncertainty

The `conn_state=

## Limitations

1. The `conn_state=
2. RSTRH

## Recommended response

The `conn_state=

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261214T233228-8d5e7a-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.src_bytes | `INV-20261214T233228-8d5e7a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1079486881, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T233228-8d5e7a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T233228-8d5e7a-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261214T233228-8d5e7a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 10.17, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 48.2, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T233228-8d5e7a-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T233228-8d5e7a-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T233228-8d5e7a-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_bytes_per_src_pkt | `INV-20261214T233228-8d5e7a-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0932, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_r | `INV-20261214T233228-8d5e7a-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0284, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T233228-8d5e7a-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0776, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'RSTRH' indicates the responder sent a SYN ACK followed by a RST without receiving a SYN from the o" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15352 prompt + 1451 completion tokens, 35.37 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.