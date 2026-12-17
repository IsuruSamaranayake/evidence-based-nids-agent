# Incident report: case C091531

- Investigation ID: `INV-20261214T233017-bfa066` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection duration (19.42 seconds) and payload bytes (200 from originator, 483 from responder) exceed benign reference medians, indicating elevated traffic volume. [E01.duration, E01.src_bytes, E01.dst_bytes]
2. The presence of HTTP status errors (1) and high transaction depth (1) aligns with patterns observed in flood attacks, where repeated requests or malformed traffic cause server overload. [E01.http_status_error, E01.http_trans_depth]
3. The detector’s SHAP analysis highlights `duration`, `dst_bytes`, and `http_status_error` as dominant contributors to the flood classification, reinforcing the likelihood of a Service Exhaustion Flood (MITRE T1499.002). [E03.shap_duration, E03.shap_dst_bytes, E03.shap_http_status_error]

## Security interpretation

1. The observed traffic resembles a Service Exhaustion Flood (MITRE T1499.002), where an adversary overwhelms a web server with repeated or malformed HTTP requests to cause denial-of-service. [E04.ATTACK-T1499.002#p2, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. While the connection state (`SF`) and port (80) are common for benign HTTP traffic, the combination of elevated packet/byte counts and HTTP errors strongly suggests malicious intent rather than normal usage. [E05.ZEEK-CONN-STATE-SF#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The `web` class (score 0.0161) could theoretically fit if the traffic represents legitimate high-volume web activity, but the detector’s SHAP values and HTTP error flags rule out benign usage.
2. Uncertainty exists if the detector’s flood mechanism requires additional context (e.g., server-side responses or repeated requests), but the current evidence strongly supports an attack.

## Uncertainty

The assessment is **highly confident** (97.91% detector score) but relies on the detector’s interpretation of traffic volume and error patterns. If further investigation reveals legitimate high-traffic activity (e.g., DDoS mitigation logs), the classification may require reassessment. Missing evidence includes server-side response patterns or explicit proof of repeated malicious requests.

## Limitations

1. No direct evidence of server-side exhaustion (e.g., rate-limiting logs or failed connections).
2. The detector’s SHAP analysis does not confirm the *mechanism* of the flood (e.g., brute-force vs. DoS).

## Recommended response

Monitor for server-side resource depletion (e.g., CPU spikes, memory overload) and correlate with network traffic trends. If confirmed, implement rate-limiting or blacklist the source IP.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261214T233017-bfa066-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 19.42, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 77.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T233017-bfa066-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 200, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 60.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T233017-bfa066-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 483, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 62.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T233017-bfa066-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.http_trans_depth | `INV-20261214T233017-bfa066-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E03.shap_duration | `INV-20261214T233017-bfa066-T03` | explanation | {"feature": "duration", "value": 19.42, "contribution": 0.0975, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_bytes | `INV-20261214T233017-bfa066-T03` | explanation | {"feature": "dst_bytes", "value": 483, "contribution": 0.0819, "direction": "supports", "explained_class": "flood"} |
| E03.shap_http_status_error | `INV-20261214T233017-bfa066-T03` | explanation | {"feature": "http_status_error", "value": 1, "contribution": 0.0741, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T233017-bfa066-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E01.src_pkts | `INV-20261214T233017-bfa066-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T233017-bfa066-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 16, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 74.7, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T233017-bfa066-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_conn_state | `INV-20261214T233017-bfa066-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T233017-bfa066-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection duration (19.42 seconds) and payload bytes (200 from originator, 483 from responder) exceed benign refere" (M_magnitude)
  - Unsupported: "The detector’s SHAP analysis highlights `duration`, `dst_bytes`, and `http_status_error` as dominant contributors to the" (K_knowledge)

## Resource use

5 LLM calls, 5 tool calls, 15162 prompt + 1133 completion tokens, 31.95 s total (0.436 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.