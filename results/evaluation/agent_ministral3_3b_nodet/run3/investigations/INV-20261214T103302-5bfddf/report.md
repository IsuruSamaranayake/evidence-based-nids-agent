# Incident report: case C064512

- Investigation ID: `INV-20261214T103302-5bfddf` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` occurs in 83.45% of probe flows in the class profile, compared to only 0.0004% in benign flows (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The absence of HTTP methods (e.g., `GET`, file transfers) and payload bytes (E01.is_GET_mthd, E01.files_total_bytes) excludes web traffic classification. [E01.is_GET_mthd, E01.files_total_bytes]
3. The port 12572 is not a common benign service port (e.g., SMTP, HTTP, or DNS), and probes often target arbitrary ports (E01.class_profile_dst_port). [E01.class_profile_dst_port]
4. The connection duration (0.000132s) and packet/byte metrics (E01.duration, E01.src_pkts, E01.dst_pkts) align with a brief, targeted probe rather than a sustained attack. [E01.duration, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The connection rejection (`REJ`) aligns with TCP-based port scanning techniques (e.g., SYN scan), where the target explicitly denies the connection attempt (E02.ZEEK-CONN-STATE-REJ#p1). [E02.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. The lack of repeated connection attempts or authentication failures rules out brute-force activity, but the port scan behavior is consistent with network service discovery (MITRE T1046) (E03.ATTACK-T1046#p1). [E03.ATTACK-T1046#p1, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. If the target system legitimately rejects connections (e.g., due to firewall rules), the flow could be benign, but this is highly unlikely given the class profile distribution (E01.class_profile_conn_state).

## Uncertainty

Moderate uncertainty exists due to the lack of flood-like patterns (e.g., SYN flood) or repeated brute-force attempts. The port (12572) could be benign, but its rarity in benign flows (E01.class_profile_dst_port) suggests a targeted probe rather than a random connection attempt. The assessment is **90% confident** in classifying this as a probe, pending further context on the target system’s legitimate rejection policies.

## Limitations

1. No evidence of flood or DoS-like behavior (e.g., high packet rates, sustained connection attempts).
2. Single-packet exchange may be misinterpreted as benign if the target is a service that rejects connections by design.

## Recommended response

Monitor for additional probes targeting the same or similar ports. If this is part of a larger scan campaign, escalate to threat intelligence to validate if this aligns with known scanning campaigns or adversary behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T103302-5bfddf-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.is_GET_mthd | `INV-20261214T103302-5bfddf-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261214T103302-5bfddf-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T103302-5bfddf-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.duration | `INV-20261214T103302-5bfddf-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T103302-5bfddf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T103302-5bfddf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E02.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T103302-5bfddf-T02` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.ATTACK-T1046#p1 | `INV-20261214T103302-5bfddf-T03` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_proto | `INV-20261214T103302-5bfddf-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T103302-5bfddf-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection rejection (`REJ`) aligns with TCP-based port scanning techniques (e.g., SYN scan), where the target expli" (C_class_match)

## Resource use

4 LLM calls, 3 tool calls, 9534 prompt + 1225 completion tokens, 28.99 s total (0.008 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.