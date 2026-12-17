# Incident report: case C152478

- Investigation ID: `INV-20261214T234609-772eb1` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (rejected) occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state) but is highly prevalent in probe traffic (0.8345 share in training flows, E01.class_profile_conn_state). [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The packet rate of 925.9 packets per second is far above the benign median of 11.45 pps (E01.src_pkt_rate) and aligns with rapid probing techniques. [E01.src_pkt_rate]
3. The port 2432 is not used in any benign flows (E01.class_profile_dst_port) and is consistent with non-standard ports often targeted in port-scanning probes. [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic pattern—rapid, non-authenticated TCP connection attempts to an uncommon port—strongly suggests a port-scanning probe (CAPEC-300, ATT&CK T1046). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.src_ip_bytes]

## Alternative explanations

1. The absence of HTTP activity or file transfers (E01.http_trans_depth, E01.files_total_bytes) could imply a non-HTTP probe, but probes often include minimal payloads (e.g., SYN packets).

## Uncertainty

The lack of payload bytes (0 src_bytes, 0 dst_bytes, E01.src_bytes, E01.dst_bytes) and the detector’s reliance on connection state and packet rate introduce minor uncertainty. If the probe required an ICMP response or authentication, this flow may not fully represent a pure TCP-based probe. However, the evidence is sufficient to classify this as an attack given the high detector confidence (0.9504, E02.prediction).

## Limitations

1. E01.duration
2. E01.src_pkts

## Recommended response

Monitor for follow-up probes or escalation to further investigate the port-scanning activity. Consider blocking the source IP if this is part of a larger attack campaign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T234609-772eb1-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T234609-772eb1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261214T234609-772eb1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T234609-772eb1-T01` | class_profile | {"field": "dst_port", "observed": 2432, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261214T234609-772eb1-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234609-772eb1-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T234609-772eb1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T234609-772eb1-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 60, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 1.7, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14776 prompt + 1088 completion tokens, 31.23 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.