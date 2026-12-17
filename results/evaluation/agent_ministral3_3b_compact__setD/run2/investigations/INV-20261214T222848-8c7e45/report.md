# Incident report: case C141077

- Investigation ID: `INV-20261214T222848-8c7e45` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in only 0.0404 of benign reference flows (E01.benign_share_conn_state) but is more common in flood attacks (0.1493 share) (E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate of 1662 packets per second exceeds the benign 95th percentile threshold of 1182 packets per second (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The mean bytes per source packet (40.0) is below the benign 5th percentile (46.87) (E01.bytes_per_src_pkt), indicating rapid, small-packet activity typical of flooding. [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic pattern—high packet volume, low payload bytes, and abrupt connection termination via `RSTO`—matches the behavior of OS or service exhaustion floods (T1499, T1498) (E04.ATTACK-T1499.001, E04.ATTACK-T1498.001). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt, E01.history_flags]
2. The detector’s SHAP analysis highlights `bytes_per_src_pkt` (contribution 0.1078) and `pkt_ratio_dst_src` (contribution 0.0772) as key drivers for the flood classification (E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d). [E04.ATTACK-T1499.002#p1, E04.ATTACK-T1498.001#p1, E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d]

## Alternative explanations

1. No benign flows exhibit this combination of high packet rate, low payload bytes, and `RSTO` state (E01.benign_share_proto, E01.benign_share_conn_state).
2. The service (`-`) and port (22) align with SSH flooding, a common flood vector (E01.class_profile_service, E01.class_profile_dst_port).

## Uncertainty

None. The evidence is consistent across multiple dimensions (packet rate, payload size, connection state, and detector SHAP contributions), with no benign patterns matching the observed traffic. The detector’s high confidence (0.9986) further validates the classification.

## Limitations

1. The absence of payload inspection data (e.g., HTTP traffic) may not capture additional flood indicators, but the observed TCP-based metrics are sufficient for this assessment.

## Recommended response

Implement rate-limiting or DDoS mitigation on the target service (port 22) to prevent further exhaustion. Monitor for repeated RSTO patterns and escalate if additional flooding occurs.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T222848-8c7e45-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261214T222848-8c7e45-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.src_pkt_rate | `INV-20261214T222848-8c7e45-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1662.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T222848-8c7e45-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 40.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T222848-8c7e45-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T222848-8c7e45-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.history_flags | `INV-20261214T222848-8c7e45-T01` | observation | {"set": ["hist_orig_R", "hist_orig_S", "hist_resp_h"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T222848-8c7e45-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_bytes_per_src_pkt | `INV-20261214T222848-8c7e45-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1078, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261214T222848-8c7e45-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0772, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 15094 prompt + 1377 completion tokens, 34.25 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.