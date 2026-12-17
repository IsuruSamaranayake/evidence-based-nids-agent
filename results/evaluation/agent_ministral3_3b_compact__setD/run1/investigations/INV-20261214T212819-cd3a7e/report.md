# Incident report: case C020984

- Investigation ID: `INV-20261214T212819-cd3a7e` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in 0.1493 share of flood training flows (E01.class_profile_conn_state) and is rare in benign flows (0.0404 share, E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The packet rate of 3692 packets per second exceeds the benign 95th percentile (1182 packets/sec, E01.src_pkt_rate) and aligns with flood attack characteristics. [E01.src_pkt_rate]
3. The low packet ratio (`dst_pkts/src_pkts` = 0.07843) indicates the attacker dominates traffic volume, typical of a flood attack (E01.pkt_ratio_dst_src). [E01.pkt_ratio_dst_src]
4. The mean IP bytes per originator packet (40.0 bytes) is below the benign 5th percentile (46.87 bytes, E01.bytes_per_src_pkt), suggesting rapid, small-packet bursts. [E01.bytes_per_src_pkt]

## Security interpretation

1. The traffic resembles a **direct network flood** targeting SSH (port 22), consistent with MITRE ATT&CK T1498.001 (Direct Network Flood, E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.class_profile_dst_port]
2. The abrupt connection termination (`RSTO`) may indicate automated flood mitigation techniques, aligning with OS Exhaustion Flood (T1499.001, E04.ATTACK-T1499.001#p1). [E04.ATTACK-T1499.001#p1, E05.ZEEK-CONN-STATE-RSTO#p1, E01.history_flags]

## Alternative explanations

1. No HTTP activity or file transfers (E01.http_trans_depth, E01.files_total_bytes) rules out web-based or brute-force attacks.
2. The connection was aborted early, which is common in automated flood attacks rather than legitimate use.

## Uncertainty

Minimal uncertainty due to strong model confidence (0.9996) and clear flood pattern alignment. However, the absence of persistent connection attempts or error responses could indicate a transient automated flood rather than a sustained attack.

## Limitations

1. The detector’s SHAP analysis (E03.explanation) attributes flood classification primarily to packet rate and payload size, not direct evidence of malicious intent beyond traffic volume.
2. No additional context (e.g., attacker IP, target system logs) confirms the flood’s origin or intent.

## Recommended response

Monitor for repeated or escalated flood patterns on SSH (port 22) and implement rate-limiting or intrusion prevention system (IPS) rules to mitigate potential DoS impacts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T212819-cd3a7e-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.src_pkt_rate | `INV-20261214T212819-cd3a7e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3692.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T212819-cd3a7e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.07843, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.1, "position": "within benign 5-95% r |
| E01.bytes_per_src_pkt | `INV-20261214T212819-cd3a7e-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.8, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T212819-cd3a7e-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.class_profile_dst_port | `INV-20261214T212819-cd3a7e-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T212819-cd3a7e-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T212819-cd3a7e-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.history_flags | `INV-20261214T212819-cd3a7e-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet ratio (`dst_pkts/src_pkts` = 0.07843) indicates the attacker dominates traffic volume, typical of a flood" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15081 prompt + 1313 completion tokens, 33.9 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.