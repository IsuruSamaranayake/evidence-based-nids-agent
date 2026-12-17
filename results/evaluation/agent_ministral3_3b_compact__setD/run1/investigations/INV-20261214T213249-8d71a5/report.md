# Incident report: case C177910

- Investigation ID: `INV-20261214T213249-8d71a5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP on port 80, a common target for flood attacks targeting web services (E01.class_profile_dst_port). [E01.class_profile_dst_port]
2. The connection state 'RSTRH' indicates the responder sent a SYN ACK followed by a RST, with no SYN from the originator, resembling a half-open connection or SYN flood attempt (E05.ZEEK-CONN-STATE-RSTRH#p1). [E05.ZEEK-CONN-STATE-RSTRH#p1]
3. Extremely high `src_bytes` (1.07 GB) and low `dst_bytes` (0) indicate an asymmetric flood where the attacker sends massive traffic without receiving replies (E01.src_bytes, E01.dst_bytes). [E01.src_bytes, E01.dst_bytes]
4. Low `bytes_per_src_pkt` (40 bytes) is below the benign 5th percentile, suggesting unusually small packets, which may indicate fragmentation or malformed traffic (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) or T1499.002 (Service Exhaustion Flood), where attackers overwhelm network services (e.g., HTTP) with traffic to cause denial-of-service (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.src_bytes, E01.dst_bytes, E01.bytes_per_src_pkt]
2. The detector’s SHAP analysis highlights `bytes_per_src_pkt`, `hist_resp_r`, and `dst_port` as key features supporting the flood classification, reinforcing the likelihood of a DoS attack (E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_r, E03.shap_dst_port). [E04.ATTACK-T1498.001#p1, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_r, E03.shap_dst_port]

## Alternative explanations

1. The `RSTRH` state alone could theoretically indicate a legitimate half-open connection or a misbehaving client, but the extreme asymmetry in traffic volume and absence of reply traffic strongly suggest malicious intent (E05.ZEEK-CONN-STATE-RSTRH#p1).

## Uncertainty

Low uncertainty due to strong evidence alignment with flood attack mechanisms, but benign probability remains negligible (0.0001) and no direct evidence of legitimate interaction (e.g., HTTP requests/replies).

## Limitations

1. The detector’s classification relies on SHAP-based feature attribution, which describes model behavior rather than the real-world cause of the traffic (E03.explanation).

## Recommended response

Implement rate-limiting or traffic shaping on HTTP port 80 to mitigate potential DoS impact. Monitor for repeated SYN flood patterns and investigate responder logs for connection aborts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T213249-8d71a5-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E05.ZEEK-CONN-STATE-RSTRH#p1 | `INV-20261214T213249-8d71a5-T05` | passage | Zeek Conn::Info: conn_state RSTRH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTRH: Responder sent a SYN ACK followed by a RST, we never saw a SYN from the (purported) originator...." |
| E01.src_bytes | `INV-20261214T213249-8d71a5-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 1079486881, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T213249-8d71a5-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T213249-8d71a5-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.5, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T213249-8d71a5-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T213249-8d71a5-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T213249-8d71a5-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_bytes_per_src_pkt | `INV-20261214T213249-8d71a5-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0932, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_r | `INV-20261214T213249-8d71a5-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0284, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T213249-8d71a5-T03` | explanation | {"feature": "dst_port", "value": 80, "contribution": 0.0776, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'RSTRH' indicates the responder sent a SYN ACK followed by a RST, with no SYN from the originator, " (C_class_match)
  - Unsupported: "Extremely high `src_bytes` (1.07 GB) and low `dst_bytes` (0) indicate an asymmetric flood where the attacker sends massi" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 15499 prompt + 1746 completion tokens, 37.95 s total (0.447 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.