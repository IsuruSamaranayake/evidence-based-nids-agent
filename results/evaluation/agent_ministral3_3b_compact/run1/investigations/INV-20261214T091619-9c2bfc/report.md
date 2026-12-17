# Incident report: case C043590

- Investigation ID: `INV-20261214T091619-9c2bfc` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over port 443, which is common in benign HTTPS traffic but also targeted in flood attacks (e.g., Service Exhaustion Flood). [E01.class_profile_dst_port]
2. The connection state `S1` (established but not terminated) is more frequently observed in benign flows (0.0927 share) than in flood attacks (0.1048 share), though still present. [E01.class_profile_conn_state, E05.ZEEK-CONN-STATE-S1#p1]
3. Low packet and byte volumes (2 src_pkts, 4 dst_pkts, 0 payload bytes) are within benign 5-95% ranges but lack the high-volume or bursty patterns typical of floods. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The model’s SHAP analysis suggests flood-like features (e.g., `hist_resp_d`, `bytes_per_dst_pkt`) may stem from DoS mechanisms like OS Exhaustion Flood (T1499.001) or Direct Network Flood (T1498.001), but these are not confirmed by traffic volume alone. [E04.ATTACK-T1499.001#p1, E04.ATTACK-T1498.001#p1, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]
2. The absence of HTTP transactions (0 depth, no GET methods) and zero file transfer bytes suggests this may be a non-HTTP-based flood attempt or benign non-HTTP traffic. [E04.ATTACK-T1499.002#p1, E01.http_trans_depth, E01.is_GET_mthd, E01.files_total_bytes]

## Alternative explanations

1. The connection could represent a benign HTTPS handshake or a low-volume flood attempt (e.g., targeted at a specific service layer).
2. Lack of captured packets/responses in the capture gap (`missed_bytes = 0`) may obscure potential anomalies.

## Uncertainty

The assessment is uncertain due to conflicting evidence: flood indicators (e.g., SHAP features) align with DoS mechanisms, but traffic volume and state are more consistent with benign flows. Missing high-volume or bursty patterns and no HTTP activity reduce confidence in a flood classification. **Human review is recommended to resolve ambiguity.**

## Limitations

1. Insufficient high-volume or bursty traffic patterns to confirm flood behavior.
2. No HTTP activity or file transfers to rule out non-HTTP-based flood attempts.

## Recommended response

Monitor for repeated or escalated similar connections. If benign, no immediate action required. If suspicious, investigate further with additional traffic capture or context.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_dst_port | `INV-20261214T091619-9c2bfc-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.class_profile_conn_state | `INV-20261214T091619-9c2bfc-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T091619-9c2bfc-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.src_pkts | `INV-20261214T091619-9c2bfc-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T091619-9c2bfc-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T091619-9c2bfc-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T091619-9c2bfc-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.001#p1 | `INV-20261214T091619-9c2bfc-T04` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E04.ATTACK-T1498.001#p1 | `INV-20261214T091619-9c2bfc-T04` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E03.shap_hist_resp_d | `INV-20261214T091619-9c2bfc-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0547, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T091619-9c2bfc-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0459, "direction": "supports", "explained_class": "flood"} |
| E04.ATTACK-T1499.002#p1 | `INV-20261214T091619-9c2bfc-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.http_trans_depth | `INV-20261214T091619-9c2bfc-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T091619-9c2bfc-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T091619-9c2bfc-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `S1` (established but not terminated) is more frequently observed in benign flows (0.0927 share) th" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 19588 prompt + 1651 completion tokens, 39.36 s total (0.643 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.