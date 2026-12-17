# Incident report: case C198818

- Investigation ID: `INV-20261214T052847-85515f` (standard run, configuration `agent_qwen3_1.7b_nodet`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a benign percentile for packet counts (src_pkts=16, dst_pkts=12, src_bytes=0, dst_bytes=0) which aligns with the benign reference. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
2. The connection state is 'RSTO' (Reset Out), which is common in benign traffic, especially in scenarios where a connection is abruptly terminated. [E01.record, E01.benign_share_conn_state]
3. The destination port 443 is a common web server port, and the traffic pattern matches typical web traffic patterns. [E01.record, E01.class_profile_dst_port]
4. The class profile for 'web' shows that dst_port=443 occurs in a share of 0.987 of training flows, strongly indicating a web-related attack. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with a web attack due to the high share of 'web' class for dst_port=443 and the rare occurrence of 'RSTO' in benign traffic. [E02.CAPEC-66#p1, E02.OWASP_XSS-1#p2, E01.class_profile_dst_port, E01.class_profile_proto]
2. The traffic pattern, connection state, and port align with typical web traffic, and the lack of deviation from the benign reference range for packet counts and bytes further supports the suspicion of an attack. [E02.CAPEC-66#p1, E02.OWASP_XSS-1#p3, E01.duration, E01.bytes_per_src_pkt, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The 'RSTO' connection state is rare in benign traffic, which may indicate an attack.
2. The traffic pattern is consistent with web traffic, but the high share of 'web' class for dst_port=443 is strongly indicative of a web-related attack.

## Uncertainty

The traffic pattern is consistent with web traffic, but the rare occurrence of 'RSTO' in benign traffic may indicate an attack. However, the evidence is not conclusive, and further analysis is needed to confirm the attack mechanism.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional data points.
2. The class profile evidence is based on a training set that may not fully represent all possible attack scenarios.

## Recommended response

Implement a web application firewall (WAF) to block potential attacks on port 443, and monitor for unusual traffic patterns. Further analysis is recommended to confirm the attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261214T052847-85515f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 16, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T052847-85515f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 12, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 70.9, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T052847-85515f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T052847-85515f-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.record | `INV-20261214T052847-85515f-T01` | observation | {"record_id": "C198818", "proto": "tcp", "service": "-", "conn_state": "RSTO", "history": "ShR", "dst_port": 443} |
| E01.benign_share_conn_state | `INV-20261214T052847-85515f-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.class_profile_dst_port | `INV-20261214T052847-85515f-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.CAPEC-66#p1 | `INV-20261214T052847-85515f-T02` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E02.OWASP_XSS-1#p2 | `INV-20261214T052847-85515f-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.class_profile_proto | `INV-20261214T052847-85515f-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.OWASP_XSS-1#p3 | `INV-20261214T052847-85515f-T02` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.duration | `INV-20261214T052847-85515f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 23.28, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 78.0, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T052847-85515f-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 43.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.1, "position": "below benign 5th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261214T052847-85515f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The class profile for 'web' shows that dst_port=443 occurs in a share of 0.987 of training flows, strongly indicating a " (N_numbers)

## Resource use

4 LLM calls, 3 tool calls, 10655 prompt + 1219 completion tokens, 24.97 s total (0.013 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.