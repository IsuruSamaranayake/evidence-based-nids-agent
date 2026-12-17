# Incident report: case C141077

- Investigation ID: `INV-20261214T212710-54ca15` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in 0.1493 share of flood training flows (E01.class_profile_conn_state) and is rare in benign flows (0.0404 share, E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The packet rate of 1662 packets per second exceeds the benign 95th percentile threshold of 1182 packets per second (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The mean bytes per source packet (40.0) is below the benign 5th percentile (46.87 bytes, E01.bytes_per_src_pkt), indicating rapid, small packets typical of flooding. [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with **Direct Network Floods** (MITRE ATT&CK T1498.001), where adversaries send high-volume, small packets to exhaust network resources (E04.ATTACK-T1498.001#p1). [E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.class_profile_conn_state]
2. The `RSTO` connection state (aborted connection attempt) may reflect a failed attempt to maintain a connection under sustained flooding pressure, consistent with OS or service exhaustion (E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.class_profile_conn_state, E01.history_flags]

## Alternative explanations

1. No evidence contradicts the flood classification, but the detector’s prediction is supported by SHAP analysis (E03.explanation) and extreme packet rate metrics (E01.src_pkt_rate).

## Uncertainty

No conflicting evidence exists, but the detector’s confidence (0.9986) is exceptionally high, and the observed traffic pattern is consistent with a deliberate DoS attack mechanism. The absence of HTTP traffic or repeated connection attempts rules out brute-force or web-based flooding.

## Limitations

1. The model’s SHAP attribution describes model behaviour, not the real-world cause of the traffic (E03.explanation).

## Recommended response

Implement rate-limiting or traffic shaping to mitigate potential DoS impact, monitor for sustained flooding patterns, and investigate system resource utilization under the observed attack signature.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T212710-54ca15-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.src_pkt_rate | `INV-20261214T212710-54ca15-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1662.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T212710-54ca15-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T212710-54ca15-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T212710-54ca15-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T212710-54ca15-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.history_flags | `INV-20261214T212710-54ca15-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15060 prompt + 1236 completion tokens, 33.53 s total (0.428 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.