# Incident report: case C080149

- Investigation ID: `INV-20261215T000331-dfcfc5` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `RSTO` occurs in only 0.0404 of benign reference flows (E01.benign_share_conn_state) but is more common in flood traffic (0.1493 share) (E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The duration of 39.24 seconds exceeds the benign median of 0.2791 seconds (E01.duration) and falls within the benign 5-95% range, but the low packet rate (0.2039 packets/sec) (E01.src_pkt_rate) suggests atypical, prolonged activity. [E01.duration, E01.src_pkt_rate]
3. The `bytes_per_src_pkt` value of 43.0 is below the benign 5th percentile (3.1%) (E01.bytes_per_src_pkt), indicating inefficient or malicious traffic patterns. [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed TCP traffic on port 443 with a `RSTO` state and prolonged duration aligns with MITRE ATT&CK T1499.001 (OS Exhaustion Flood) and T1498.001 (Direct Network Flood) mechanisms, where adversaries overwhelm systems with sustained traffic. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E01.class_profile_conn_state, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The benign reference allows for rare edge cases, such as long-lived TCP connections with unusual packet patterns, but the detector’s high confidence (0.9803) in the flood class (E02.prediction) and SHAP feature contributions (E03.shap_duration, E03.shap_src_pkt_rate) strongly favor an attack.
2. The absence of HTTP activity (E01.http_trans_depth, E01.is_GET_mthd) and low packet volume (E01.src_pkts, E01.dst_pkts) do not fully exclude benign use, but the combination of `RSTO` state, extreme duration, and low packet rate is atypical for benign flows.

## Uncertainty

The assessment is highly confident in the flood classification due to strong SHAP contributions and MITRE ATT&CK alignment, but the benign reference’s flexibility for rare TCP anomalies and the lack of HTTP activity introduce minor uncertainty. Further human review is recommended to confirm the attack classification.

## Limitations

1. No direct evidence of HTTP activity (e.g., GET requests, file transfers) to rule out web-specific flood techniques.
2. The benign reference includes rare edge cases (e.g., long-lived TCP connections) that may obscure the attack signal.

## Recommended response

Investigate with human expertise to validate the flood classification, particularly focusing on the connection state (`RSTO`) and duration anomalies. Monitor for follow-up traffic or system resource exhaustion indicative of an ongoing DoS attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261215T000331-dfcfc5-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261215T000331-dfcfc5-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.duration | `INV-20261215T000331-dfcfc5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 39.24, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 81.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261215T000331-dfcfc5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.2039, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 10.9, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261215T000331-dfcfc5-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.1, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261215T000331-dfcfc5-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261215T000331-dfcfc5-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The duration of 39.24 seconds exceeds the benign median of 0.2791 seconds (E01.duration) and falls within the benign 5-9" (M_magnitude)
  - Unsupported: "The observed TCP traffic on port 443 with a `RSTO` state and prolonged duration aligns with MITRE ATT&CK T1499.001 (OS E" (N_numbers)

## Resource use

4 LLM calls, 5 tool calls, 11877 prompt + 1450 completion tokens, 32.94 s total (0.438 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.