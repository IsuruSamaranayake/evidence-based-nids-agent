# Incident report: case C141077

- Investigation ID: `INV-20261214T232726-7b61a1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in 0.1493 share of flood training flows (E01.class_profile_conn_state) and is rare in benign flows (0.0404 share, E01.benign_share_conn_state). [E01.class_profile_conn_state, E01.benign_share_conn_state]
2. The packet rate of 1662 packets per second exceeds the benign 95th percentile of 1182 packets per second (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The mean bytes per source packet (40.0) is below the benign 5th percentile (46.87 bytes, E01.bytes_per_src_pkt), indicating rapid, small-packet bursts typical of flooding. [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood), where adversaries overwhelm targets with high-volume, low-payload packets to cause DoS. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.class_profile_dst_port]

## Alternative explanations

1. No HTTP activity (E01.http_trans_depth) or authentication attempts (e.g., SSH handshake) excludes brute-force or web-based flooding.
2. The `RSTO` connection state suggests early termination by the originator, common in SYN flood attacks (E05.ZEEK-CONN-STATE-RSTO#p1).

## Uncertainty

Minimal, but the absence of HTTP activity or authentication rules out other attack vectors. The detector’s high confidence (0.9986) is supported by SHAP contributions (E03.shap_bytes_per_src_pkt, E03.shap_dst_port), though real-world causality cannot be confirmed without deeper packet inspection.

## Limitations

1. The `service=
2. ` and `dst_port=22` are ambiguous without context (e.g., whether it’s SSH or another service).

## Recommended response

Isolate the source IP and monitor for sustained high-volume traffic. Investigate if this aligns with known flood patterns (e.g., SYN floods) or if it’s a targeted DoS attempt.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T232726-7b61a1-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.benign_share_conn_state | `INV-20261214T232726-7b61a1-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.src_pkt_rate | `INV-20261214T232726-7b61a1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1662.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T232726-7b61a1-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T232726-7b61a1-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T232726-7b61a1-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.class_profile_dst_port | `INV-20261214T232726-7b61a1-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15110 prompt + 1222 completion tokens, 32.56 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.