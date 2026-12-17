# Incident report: case C162181

- Investigation ID: `INV-20261214T213910-7b79c6` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ` (rejected attempt), which occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1453 packets per second exceeds the benign 95th percentile (1182.0) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The destination port 27853 does not appear in benign traffic (0.0 share) and is not among the top ports for benign flows (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The mean IP bytes per originator packet (44.0) is below the benign 5th percentile (46.87) (E01.bytes_per_src_pkt). [E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic aligns with port scanning techniques (CAPEC-300, CAPEC-308) where attackers probe closed ports via rapid, non-standard packet bursts (E04.CAPEC-300#p1, E04.CAPEC-308#p2). [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]
2. The connection rejection (`REJ`) and high packet rate suggest network service discovery (ATTACK-T1046), where adversaries enumerate open/closed ports (E04.ATTACK-T1046#p1). [E04.ATTACK-T1046#p1, E01.src_pkts, E01.duration, E01.history_flags]

## Alternative explanations

1. No conflicting benign patterns were observed, but the detector’s high confidence (0.9974) is based on model attribution rather than real-world causality (E03.explanation).

## Uncertainty

The assessment is highly confident due to the detector’s strong prediction (0.9974 vs. benign 0.0001) and alignment of key features (high rate, `REJ`, non-standard port). However, the model’s SHAP contributions (e.g., `bytes_per_src_pkt`, `src_pkt_rate`) do not directly explain *why* the port 27853 was targeted, only that the traffic resembles probe behavior. No additional evidence contradicts the probe classification.

## Limitations

1. No contextual metadata (e.g., IP reputation, user behavior) to validate port 27853’s relevance to a specific target.

## Recommended response

Isolate the source IP and monitor for repeated scans on non-standard ports. Investigate if this aligns with known scanning campaigns or internal vulnerabilities.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T213910-7b79c6-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T213910-7b79c6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1453.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.3, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T213910-7b79c6-T01` | class_profile | {"field": "dst_port", "observed": 27853, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.bytes_per_src_pkt | `INV-20261214T213910-7b79c6-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T213910-7b79c6-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261214T213910-7b79c6-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.dst_pkts | `INV-20261214T213910-7b79c6-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T213910-7b79c6-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 80, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 14.2, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1046#p1 | `INV-20261214T213910-7b79c6-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.src_pkts | `INV-20261214T213910-7b79c6-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T213910-7b79c6-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000376, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 4.2, "position": "below benign 5th percentile"} |
| E01.history_flags | `INV-20261214T213910-7b79c6-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14809 prompt + 1224 completion tokens, 32.76 s total (0.452 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.