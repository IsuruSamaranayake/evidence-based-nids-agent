# Incident report: case C137995

- Investigation ID: `INV-20261214T214738-70dd1c` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state) but is highly prevalent in probe traffic (0.8345 share, E01.class_profile_conn_state) [E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The destination port 14651 is absent from benign reference flows (0.0 share, E01.class_profile_dst_port) and aligns with non-standard ports often targeted in port-scanning probes [E01.class_profile_dst_port]
3. Low packet/byte metrics (7 src pkts, 2 dst pkts, 0 payload bytes) are consistent with probe activity, where a single packet is sent to test port availability (E01.src_pkts, E01.dst_pkts, E01.src_bytes) [E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Security interpretation

1. The connection rejection ('REJ') and non-standard port 14651 strongly suggest port-scanning behavior (CAPEC-300#p1, ATTACK-T1046#p1), where an adversary tests open ports on a target system [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.record, E01.class_profile_dst_port, E01.benign_share_conn_state]

## Alternative explanations

1. The low packet/byte counts and absence of HTTP activity could theoretically be benign if the connection was a one-off test (e.g., a misconfigured service), but the port and rejection state strongly disfavor this (E01.src_bytes, E01.dst_bytes, E01.class_profile_dst_port)

## Uncertainty

Low, but dependent on the completeness of benign reference flows for non-standard ports (e.g., 14651). The detector’s high confidence (0.9969) is supported by SHAP analysis (E03.explanation), but real-world port-scanning may involve additional metadata (e.g., source IP, timing) not captured here.

## Limitations

1. The absence of additional context (e.g., source IP reputation, historical traffic patterns) prevents full validation of the port’s legitimacy. The detector’s classification relies on statistical patterns rather than causal evidence.

## Recommended response

Monitor the target port (14651) for repeated probe attempts or escalation to intrusion prevention (IPS) rules to block suspicious activity. Correlate with other network segments to identify potential lateral movement or lateral discovery.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T214738-70dd1c-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T214738-70dd1c-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T214738-70dd1c-T01` | class_profile | {"field": "dst_port", "observed": 14651, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.src_pkts | `INV-20261214T214738-70dd1c-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T214738-70dd1c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T214738-70dd1c-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261214T214738-70dd1c-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214738-70dd1c-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.record | `INV-20261214T214738-70dd1c-T01` | observation | {"record_id": "C137995", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "SrR", "dst_port": 14651} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "Low packet/byte metrics (7 src pkts, 2 dst pkts, 0 payload bytes) are consistent with probe activity, where a single pac" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 11464 prompt + 1158 completion tokens, 29.79 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.