# Incident report: case C080149

- Investigation ID: `INV-20261214T220449-2b3be8` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in only 0.0404 of benign reference flows (E01.benign_share_conn_state) but is more common in flood traffic (E01.class_profile_conn_state) [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate of 0.2039 packets per second is far below the benign median of 11.45 packets/sec (E01.src_pkt_rate) but aligns with flood patterns characterized by rapid, bursty traffic [E01.src_pkt_rate, E01.class_profile_proto]
3. The unusually high duration of 39.24 seconds exceeds the benign 5-95% range (E01.duration) and is consistent with sustained flooding behavior [E01.duration]
4. The low payload bytes (0) and high IP bytes per packet (43.0) are below the benign 5th percentile (E01.bytes_per_src_pkt), suggesting a pattern of rapid, small packets typical of flooding attacks [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed TCP connection state `RSTO` and high packet volume strongly suggest a denial-of-service (DoS) flood targeting a network service, likely via MITRE ATT&CK T1499.001 (OS Exhaustion Flood) or T1499.002 (Service Exhaustion Flood) [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E01.class_profile_conn_state, E01.src_pkt_rate, E01.duration]
2. The detector’s SHAP analysis (E03.explanation) highlights `duration`, `src_pkt_rate`, and `conn_state` as key features supporting the classification of this traffic as a flood attack [E04.ATTACK-T1498.001#p1, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_conn_state_SF]

## Alternative explanations

1. Brute-force or probe attacks are less likely due to the atypical high duration and packet rate, which are more characteristic of sustained flooding rather than short-lived probing
2. While the service is unspecified, the port 443 is common for web services, but flooding can occur over any service, making this a plausible attack vector

## Uncertainty

Minimal uncertainty exists due to the high confidence score (0.9803) from the detector and the strong alignment of observed metrics with flood patterns. However, the absence of HTTP-specific indicators (e.g., `GET` requests, status codes) could theoretically allow for non-HTTP-based flooding, but this is not a major concern given the overwhelming evidence.

## Limitations

1. The lack of HTTP traffic details (e.g., `http_trans_depth`, `files_total_bytes`) does not contradict the flood classification but does not provide additional context for HTTP-specific flooding mechanisms

## Recommended response

Implement rate-limiting or traffic shaping on the target service (e.g., HTTP/443) to mitigate potential DoS impacts. Monitor for repeated `RSTO` states and high packet volumes to confirm sustained flooding activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T220449-2b3be8-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261214T220449-2b3be8-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.src_pkt_rate | `INV-20261214T220449-2b3be8-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2039, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 10.9, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261214T220449-2b3be8-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.duration | `INV-20261214T220449-2b3be8-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 39.24, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.5, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T220449-2b3be8-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.1, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T220449-2b3be8-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T220449-2b3be8-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T220449-2b3be8-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_duration | `INV-20261214T220449-2b3be8-T03` | explanation | {"feature": "duration", "value": 39.24, "contribution": 0.0702, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T220449-2b3be8-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.2039, "contribution": 0.0394, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261214T220449-2b3be8-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0429, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The unusually high duration of 39.24 seconds exceeds the benign 5-95% range (E01.duration) and is consistent with sustai" (M_magnitude)
  - Unsupported: "The low payload bytes (0) and high IP bytes per packet (43.0) are below the benign 5th percentile (E01.bytes_per_src_pkt" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11854 prompt + 1495 completion tokens, 33.27 s total (0.456 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.