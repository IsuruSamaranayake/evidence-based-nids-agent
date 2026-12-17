# Incident report: case C105906

- Investigation ID: `INV-20261214T235819-2f1a00` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection duration (13.52 seconds) and packet rate (1.035 packets per second) are elevated compared to the benign median values (0.2791 seconds and 11.45 packets per second, respectively), though within the benign 5-95% percentile ranges. [E01.duration, E01.src_pkt_rate]
2. The connection state 'RSTO' occurs in only 0.0404 of benign reference flows but is more common in flood traffic (0.1493), suggesting a potential anomaly. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. Low payload bytes per packet (43.43) fall below the benign 5th percentile (46.87), indicating minimal data transfer, which is atypical for benign TCP traffic. [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic characteristics (low payload, elevated packet rate, and rare connection state) align with potential flood behavior, such as OS Exhaustion Floods (MITRE ATT&CK T1499.001) or Service Exhaustion Floods (MITRE ATT&CK T1499.002). [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1499.002#p1, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_bytes_per_dst_pkt]
2. However, the absence of meaningful payload data and the benign overlap in packet counts suggest this may not definitively represent a flood attack, as benign cleanup or misconfigured connections could also exhibit similar patterns. [E05.ZEEK-CONN-STATE-RSTO#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The connection could be a benign cleanup or misconfigured connection terminating abruptly, given the benign overlap in packet counts and the absence of typical attack indicators (e.g., TCP flags, reply packets).

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the model strongly predicts a flood (score 0.9402), benign overlap in packet counts and the lack of definitive attack indicators (e.g., payload depth, TCP flags) reduce confidence. Further investigation is required to confirm or refute the flood hypothesis.

## Limitations

1. The model’s reliance on features like connection duration and packet rate, which can occur in benign or benign-like scenarios, limits definitive classification.
2. The absence of HTTP or application-layer details (e.g., `http_trans_depth`, `files_total_bytes`) prevents ruling out benign or misconfigured traffic.

## Recommended response

Conduct manual review of the connection logs to verify if the traffic aligns with a flood pattern (e.g., checking for repeated SYN packets, TCP flags, or server responses). If no further evidence emerges, classify as benign with a note of uncertainty.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T235819-2f1a00-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 13.52, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 71.7, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T235819-2f1a00-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1.035, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 27.9, "position": "within benign 5-95% range"} |
| E01.benign_share_conn_state | `INV-20261214T235819-2f1a00-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_conn_state | `INV-20261214T235819-2f1a00-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.bytes_per_src_pkt | `INV-20261214T235819-2f1a00-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.43, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.3, "position": "below benign 5th percentile"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T235819-2f1a00-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T235819-2f1a00-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E03.shap_duration | `INV-20261214T235819-2f1a00-T03` | explanation | {"feature": "duration", "value": 13.52, "contribution": 0.0718, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T235819-2f1a00-T03` | explanation | {"feature": "src_pkt_rate", "value": 1.035, "contribution": 0.0367, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T235819-2f1a00-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0626, "direction": "supports", "explained_class": "flood"} |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T235819-2f1a00-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_pkts | `INV-20261214T235819-2f1a00-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T235819-2f1a00-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T235819-2f1a00-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (13.52 seconds) and packet rate (1.035 packets per second) are elevated compared to the benign m" (M_magnitude)
  - Unsupported: "However, the absence of meaningful payload data and the benign overlap in packet counts suggest this may not definitivel" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15554 prompt + 1734 completion tokens, 37.67 s total (0.453 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.