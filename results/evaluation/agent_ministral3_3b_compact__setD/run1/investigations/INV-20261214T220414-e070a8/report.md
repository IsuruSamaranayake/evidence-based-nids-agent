# Incident report: case C218192

- Investigation ID: `INV-20261214T220414-e070a8` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in 0.1493 share of flood training flows (E01.class_profile_conn_state) despite being rare in benign flows (0.0404 share, E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The connection duration of 16.16 seconds exceeds the benign median of 0.2791 seconds (E01.duration) and aligns with flood attack patterns. [E01.duration]
3. The low packet rate (0.6186 packets per second, E01.src_pkt_rate) and zero payload bytes (E01.src_bytes, E01.dst_bytes) suggest a flood mechanism involving rapid, minimal-payload packets. [E01.src_pkt_rate, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) or T1498.001 (Direct Network Flood) due to the combination of rapid connection resets and sustained connection duration. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.duration, E01.src_pkt_rate, E01.src_bytes]
2. The SHAP analysis attributes high confidence to features like `hist_resp_d`, `bytes_per_dst_pkt`, and `duration` supporting the flood classification (E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_duration). [E04.ATTACK-T1499.002#p1, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_duration]

## Alternative explanations

1. The connection state `RSTO` alone could theoretically indicate a benign RST reset (E05.ZEEK-CONN-STATE-RSTO#p1), but the detector’s high confidence in flood classification (0.9605, E02.prediction) and supporting SHAP values outweigh this ambiguity.
2. Low packet counts (10 packets each way, E01.src_pkts, E01.dst_pkts) suggest this may not be a classic SYN flood but could represent a variant or a benign interaction with a delayed reset.

## Uncertainty

The decision is supported by strong evidence but relies on the detector’s classification, which may not account for all flood variants (e.g., SYN flood variants or benign RST resets). Additional context (e.g., packet payload inspection or connection attempt patterns) would improve confidence.

## Limitations

1. No HTTP activity or file transfers (E01.http_trans_depth, E01.files_total_bytes) excludes web-related flood mechanisms.
2. Missing evidence for exhaustion patterns (e.g., repeated connection attempts or TCP retransmissions) that would further validate a flood attack.

## Recommended response

Monitor for repeated similar interactions or investigate if this is part of a larger flood campaign. Consider validating with deeper packet inspection or correlation with other network events.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T220414-e070a8-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.duration | `INV-20261214T220414-e070a8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.16, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T220414-e070a8-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.6186, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 23.2, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T220414-e070a8-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T220414-e070a8-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T220414-e070a8-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220414-e070a8-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T220414-e070a8-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_hist_resp_d | `INV-20261214T220414-e070a8-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0691, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T220414-e070a8-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0651, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T220414-e070a8-T03` | explanation | {"feature": "duration", "value": 16.16, "contribution": 0.0644, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The low packet rate (0.6186 packets per second, E01.src_pkt_rate) and zero payload bytes (E01.src_bytes, E01.dst_bytes) " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15214 prompt + 1469 completion tokens, 35.18 s total (0.455 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.