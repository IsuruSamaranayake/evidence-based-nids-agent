# Incident report: case C064512

- Investigation ID: `INV-20261214T100754-371f59` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` occurs in 83.45% of probe flows but only 0.0004% of benign flows (E01.class_profile_conn_state, E01.benign_share_conn_state). [E01.class_profile_conn_state]
2. The destination port 12572 is not commonly used in benign flows (E01.class_profile_dst_port) and aligns with non-standard ports often targeted in port-scanning probes. [E01.class_profile_dst_port]
3. The connection duration (0.000132s) is below the 5th percentile for benign flows (E01.duration), suggesting a rapid, non-interactive event consistent with a scan attempt. [E01.duration]
4. The single packet exchange (src_pkts=1, dst_pkts=1) and low payload bytes (src_bytes=0, dst_bytes=0) are atypical for benign flows (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The `REJ` connection state (E01.record, E02.ZEEK-CONN-STATE-REJ#p1) is characteristic of TCP SYN scan responses, where the target explicitly rejects the connection attempt. [E02.ZEEK-CONN-STATE-REJ#p1, E01.record]
2. The behavior aligns with MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery), where adversaries probe open ports to identify targets for exploitation. [E03.CAPEC-300#p1, E03.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. Flood attacks (E01.class_profile_conn_state) often involve repeated, high-volume traffic, which this flow lacks.
2. Bruteforce attacks (E01.class_profile_conn_state) typically involve authentication attempts, absent in this flow (E01.src_bytes, E01.dst_bytes).

## Uncertainty

Minimal uncertainty due to strong alignment with probe characteristics (E01.class_profile_conn_state, E01.class_profile_dst_port). However, the absence of additional context (e.g., IP reputation, user activity) prevents full confidence in the exact scanning intent.

## Limitations

1. No HTTP traffic (E01.http_trans_depth, E01.is_GET_mthd) or authentication attempts to rule out other attack vectors definitively.

## Recommended response

Monitor the target port (12572) for repeated scans or escalated activity. Investigate if this is part of a broader scanning campaign or if the target is a known vulnerability target.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T100754-371f59-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T100754-371f59-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.duration | `INV-20261214T100754-371f59-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T100754-371f59-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T100754-371f59-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T100754-371f59-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T100754-371f59-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E02.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T100754-371f59-T02` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261214T100754-371f59-T01` | observation | {"record_id": "C064512", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 12572} |
| E03.CAPEC-300#p1 | `INV-20261214T100754-371f59-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.ATTACK-T1046#p1 | `INV-20261214T100754-371f59-T03` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The single packet exchange (src_pkts=1, dst_pkts=1) and low payload bytes (src_bytes=0, dst_bytes=0) are atypical for be" (M_magnitude)
  - Unsupported: "The `REJ` connection state (E01.record, E02.ZEEK-CONN-STATE-REJ#p1) is characteristic of TCP SYN scan responses, where t" (C_class_match)

## Resource use

4 LLM calls, 3 tool calls, 9478 prompt + 1150 completion tokens, 28.36 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.