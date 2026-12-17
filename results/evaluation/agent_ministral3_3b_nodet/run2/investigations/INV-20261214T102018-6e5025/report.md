# Incident report: case C064512

- Investigation ID: `INV-20261214T102018-6e5025` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` occurs in 83.45% of probe flows but only 0.0004% of benign flows (E01.class_profile_conn_state, E01.class_profile_proto). [E01.class_profile_conn_state, E01.class_profile_proto]
2. The destination port 12572 is atypical for benign traffic, which predominantly uses ports like 53, 443, 3478, 80, or 8080 (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The connection duration (0.000132s) is below the 5th percentile for benign flows, and the packet ratio (0.5) is within benign range, but the single-packet nature aligns with a quick probe attempt (E01.duration, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src). [E01.duration, E01.src_pkts, E01.dst_pkts, E01.pkt_ratio_dst_src]
4. The Zeek history flags (`hist_orig_S`, `hist_resp_r`) indicate a TCP connection attempt followed by a rejection, consistent with a probe mechanism (E01.history_flags, E02.ZEEK-CONN-STATE-REJ#p1). [E01.history_flags, E02.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The connection rejection (`REJ`) and atypical port (12572) strongly suggest a port-scanning probe attempt, as documented in MITRE CAPEC-300 (E03.CAPEC-300#p1). [E03.CAPEC-300#p1, E01.class_profile_conn_state, E01.class_profile_dst_port, E01.duration]
2. The lack of sustained traffic or authentication attempts rules out brute-force or web-based attacks, which would exhibit longer-lived connections or HTTP activity (E01.class_profile_proto, E01.class_profile_service). [E03.CAPEC-300#p1, E03.ATTACK-T1046#p1, E01.class_profile_proto, E01.class_profile_service, E01.src_bytes]

## Alternative explanations

1. Flood attacks (E01.class_profile_conn_state, E01.src_pkts) are unlikely due to the single-packet nature of the flow.
2. Bruteforce attacks (E01.class_profile_proto, E01.src_bytes) are unlikely due to the absence of authentication attempts or payload data.

## Uncertainty

Minimal uncertainty due to strong alignment with probe characteristics, but no additional context (e.g., source IP reputation, application-layer details) confirms the attacker’s intent beyond port discovery.

## Limitations

1. No evidence of malicious payloads or further interaction beyond the rejected connection attempt.

## Recommended response

Monitor the target port (12572) for repeated probes or escalation to deeper scanning techniques. Investigate the source IP for suspicious activity patterns or prior scanning behavior.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T102018-6e5025-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_proto | `INV-20261214T102018-6e5025-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_dst_port | `INV-20261214T102018-6e5025-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E01.duration | `INV-20261214T102018-6e5025-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000132, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.0, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T102018-6e5025-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T102018-6e5025-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T102018-6e5025-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E01.history_flags | `INV-20261214T102018-6e5025-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E02.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T102018-6e5025-T02` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.CAPEC-300#p1 | `INV-20261214T102018-6e5025-T03` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E03.ATTACK-T1046#p1 | `INV-20261214T102018-6e5025-T03` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_service | `INV-20261214T102018-6e5025-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.src_bytes | `INV-20261214T102018-6e5025-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek history flags (`hist_orig_S`, `hist_resp_r`) indicate a TCP connection attempt followed by a rejection, consist" (C_class_match)
  - Unsupported: "The lack of sustained traffic or authentication attempts rules out brute-force or web-based attacks, which would exhibit" (C_class_match)

## Resource use

4 LLM calls, 3 tool calls, 9510 prompt + 1241 completion tokens, 29.46 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.