# Incident report: case C153141

- Investigation ID: `INV-20261214T102048-7fa42b` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' occurs in 83.45% of probe flows but only 0.0004% of benign flows (E01.class_profile_conn_state, E01.benign_share_conn_state). [E01.class_profile_conn_state, E01.benign_share_conn_state]
2. The destination port 92 is not commonly used in benign flows (e.g., HTTP, HTTPS, or typical service ports) but is occasionally targeted in probes (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The packet rate of 1830 packets per second exceeds the benign 95th percentile (11.45 packets/sec) and aligns with rapid scanning behavior (E01.src_pkt_rate, E01.benign_share_proto). [E01.src_pkt_rate, E01.benign_share_proto]
4. The absence of HTTP activity (no GET requests, status errors, or file transfers) suggests the connection is not a benign web interaction (E01.http_trans_depth, E01.is_GET_mthd). [E01.http_trans_depth, E01.is_GET_mthd]

## Security interpretation

1. The connection's rapid, targeted scanning behavior (high packet rate, unusual port) strongly suggests a port-scanning probe, consistent with MITRE ATT&CK T1046 (Network Service Discovery) (E01.src_pkt_rate, E01.class_profile_proto, E03.ATTACK-T1046#p1). [E03.ATTACK-T1046#p1, E01.src_pkt_rate, E01.class_profile_proto]

## Alternative explanations

1. Flood attacks (e.g., SYN floods) are less likely due to the connection state 'REJ', which typically indicates a closed/filtered port rather than sustained flooding (E01.class_profile_conn_state, E03.CAPEC-300#p1).
2. Bruteforce attacks are less likely because they typically target common ports (e.g., SSH, HTTP) rather than arbitrary ports like 92 (E01.class_profile_service, E01.class_profile_dst_port).

## Uncertainty

The decision relies on the absence of conflicting evidence for other classes, but confirmation of port 92’s relevance to probes or custom scanning would strengthen the assessment. The certainty is high given the strong alignment with probe characteristics but remains conditional on further validation.

## Limitations

1. No additional context on the target’s port 92 or the scanner’s intent beyond the Zeek capture.

## Recommended response

Monitor and log the port 92 activity for further reconnaissance or escalation if additional probes are detected. Consider blocking or restricting access to port 92 if it is deemed non-critical.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T102048-7fa42b-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.benign_share_conn_state | `INV-20261214T102048-7fa42b-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_dst_port | `INV-20261214T102048-7fa42b-T01` | class_profile | {"field": "dst_port", "observed": 92, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.src_pkt_rate | `INV-20261214T102048-7fa42b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1830.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.benign_share_proto | `INV-20261214T102048-7fa42b-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.http_trans_depth | `INV-20261214T102048-7fa42b-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T102048-7fa42b-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E03.ATTACK-T1046#p1 | `INV-20261214T102048-7fa42b-T03` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_proto | `INV-20261214T102048-7fa42b-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 3 tool calls, 9529 prompt + 1148 completion tokens, 28.67 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.