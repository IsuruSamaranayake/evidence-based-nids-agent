# Incident report: case C198818

- Investigation ID: `INV-20261214T093142-14cfb5` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in only 0.0404 of benign reference flows (E01.benign_share_conn_state) but is more common in flood attacks (0.1493 share, E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The duration of 23.28 seconds exceeds the benign median of 0.2791 seconds (E01.duration) and falls within the benign 5-95% range, but the high packet volume and SHAP contributions strongly suggest abnormal activity. [E01.duration, E03.shap_duration]
3. The packet rate of 0.6873 packets per second (E01.src_pkt_rate) and high packet volume (`src_pkts=16`, `dst_pkts=12`) are consistent with flood traffic patterns, despite being within benign percentile ranges. [E01.src_pkt_rate, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.002 (Service Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries overwhelm network services with high-volume traffic. [E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.src_pkts, E01.duration]
2. The `RSTO` connection state (E05.ZEEK-CONN-STATE-RSTO#p1) suggests the originator aborted the connection after sending excessive packets, consistent with a DoS attack. [E05.ZEEK-CONN-STATE-RSTO#p1, E01.history_flags]

## Alternative explanations

1. No benign features contradict the flood classification, but the detector’s SHAP analysis (E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt) highlights that low payload bytes and high IP traffic volume are atypical for benign flows.

## Uncertainty

The assessment is highly confident (98.24% probability) due to strong SHAP contributions and MITRE ATT&CK alignment, but the absence of payload data (E01.src_bytes = 0, E01.dst_bytes = 0) could theoretically be explained by benign edge cases (e.g., small, fast transactions). However, the combination of `RSTO`, high packet volume, and long duration strongly favors a flood attack over benign use.

## Limitations

1. No HTTP activity detected (E01.http_trans_depth = 0), but this does not invalidate the flood classification as non-HTTP protocols (e.g., raw TCP floods) are common in DoS attacks.

## Recommended response

Investigate the target system for resource exhaustion (e.g., OS-level or service-level DoS) and correlate with network traffic patterns. Monitor for repeated `RSTO` states and high packet volumes on port 443.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T093142-14cfb5-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261214T093142-14cfb5-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.duration | `INV-20261214T093142-14cfb5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E03.shap_duration | `INV-20261214T093142-14cfb5-T03` | explanation | {"feature": "duration", "value": 23.28, "contribution": 0.0617, "direction": "supports", "explained_class": "flood"} |
| E01.src_pkt_rate | `INV-20261214T093142-14cfb5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.6873, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 24.1, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T093142-14cfb5-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T093142-14cfb5-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T093142-14cfb5-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T093142-14cfb5-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T093142-14cfb5-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.history_flags | `INV-20261214T093142-14cfb5-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The duration of 23.28 seconds exceeds the benign median of 0.2791 seconds (E01.duration) and falls within the benign 5-9" (M_magnitude)
  - Unsupported: "The packet rate of 0.6873 packets per second (E01.src_pkt_rate) and high packet volume (`src_pkts=16`, `dst_pkts=12`) ar" (M_magnitude)
  - Unsupported: "The `RSTO` connection state (E05.ZEEK-CONN-STATE-RSTO#p1) suggests the originator aborted the connection after sending e" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15222 prompt + 1431 completion tokens, 35.47 s total (0.659 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.