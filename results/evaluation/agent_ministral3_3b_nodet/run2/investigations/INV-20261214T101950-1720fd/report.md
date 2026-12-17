# Incident report: case C166450

- Investigation ID: `INV-20261214T101950-1720fd` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' and port 1783 align with common TCP SYN scan techniques, where an adversary tests open ports before exploitation. [E01.record, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The flow's duration (8e-05 seconds) and minimal packet/byte counts (1 packet, 44 IP bytes) are consistent with a brief, targeted probe rather than a sustained attack. [E01.duration, E01.src_pkts, E01.src_ip_bytes]
3. The class profile indicates 'conn_state=REJ' occurs in 0.8345 of probe flows, far exceeding benign flows (0.0004), reinforcing the probe hypothesis. [E01.class_profile_conn_state]

## Security interpretation

1. The observed REJ state and port 1783 strongly suggest a port-scanning attempt (MITRE CAPEC-300), where an adversary evaluates open ports for potential exploitation. [E02.CAPEC-300#p1, E01.record, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. While the flow lacks high traffic volume, the brief REJ state and port 1783 are indicative of a reconnaissance phase (MITRE ATT&CK T1046) rather than a DoS attack. [E02.ATTACK-T1046#p1, E01.record, E01.class_profile_conn_state]

## Alternative explanations

1. Brute-force attempts (MITRE ATT&CK T1082) are less likely due to the single REJ state and lack of repeated connection attempts.
2. Flooding attacks (MITRE ATT&CK T1499) are ruled out by the minimal packet/byte counts and short duration.

## Uncertainty

The decision relies on the port (1783) and class profile alignment, but no additional context (e.g., IP reputation, historical scans) is available to confirm the adversary’s intent. The brief nature of the flow could also indicate a legitimate service check, though this is unlikely given the low benign probability (0.0004 for REJ state).

## Limitations

1. EVIDENCE_UNAVAILABLE: No historical context or IP reputation data for this connection attempt.

## Recommended response

Monitor the target port (1783) for repeated scanning activity. If no further probes occur, the event may be benign; otherwise, investigate potential port-scanning behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T101950-1720fd-T01` | observation | {"record_id": "C166450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1783} |
| E01.class_profile_conn_state | `INV-20261214T101950-1720fd-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T101950-1720fd-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E01.duration | `INV-20261214T101950-1720fd-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T101950-1720fd-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T101950-1720fd-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 44, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E02.CAPEC-300#p1 | `INV-20261214T101950-1720fd-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T101950-1720fd-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 10153 prompt + 1106 completion tokens, 28.62 s total (0.005 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.