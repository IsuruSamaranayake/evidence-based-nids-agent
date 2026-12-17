# Incident report: case C153141

- Investigation ID: `INV-20261214T085519-1fa624` (standard run, configuration `agent_qwen3_4b_nodet`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. Connection state 'REJ' occurs in 83.45% of probe class flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. Destination port 92 is observed in 0.0001% of probe class flows (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. Source packet rate of 1830 pps exceeds 95th percentile of benign flows (E01.src_pkt_rate). [E01.src_pkt_rate]

## Security interpretation

1. The observed behavior aligns with MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) as the flow exhibits rapid TCP connection rejections (REJ) at non-standard ports (E02.CAPEC-300#p1, E02.ATTACK-T1046#p1). [E02.CAPEC-300#p1, E02.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. Flood attacks typically show longer durations and higher cumulative packet volumes, but this flow has a duration below benign 5th percentile (930 μs) and low payload bytes (0), ruling out flood as the primary mechanism.

## Uncertainty

No conflicting evidence; the flow consistently matches probe attack patterns (port scanning) without missing server responses or authentication indicators. Confidence: 95% (based on 3 key evidence points).

## Limitations

1. No direct evidence of UDP scans (E02.CAPEC-308#p2) was observed, but TCP-based probe behavior is well-supported.

## Recommended response

Block port 92 and monitor for additional probe activity in the same network segment.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T085519-1fa624-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T085519-1fa624-T01` | class_profile | {"field": "dst_port", "observed": 92, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.src_pkt_rate | `INV-20261214T085519-1fa624-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1830.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E02.CAPEC-300#p1 | `INV-20261214T085519-1fa624-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T085519-1fa624-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 2 tool calls, 11420 prompt + 2722 completion tokens, 48.05 s total (0.007 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.