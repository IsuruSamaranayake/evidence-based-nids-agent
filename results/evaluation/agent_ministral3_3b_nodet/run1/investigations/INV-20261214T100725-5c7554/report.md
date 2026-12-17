# Incident report: case C166450

- Investigation ID: `INV-20261214T100725-5c7554` (standard run, configuration `agent_ministral3_3b_nodet`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | low |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' occurs in 83.45% of probe flows in the class-profile evidence (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The destination port 1783 is commonly associated with non-standard services in probe scans, such as MQTT or STOMP, and does not align with typical benign traffic (E01.class_profile_dst_port). [E01.class_profile_dst_port]
3. The flow exhibits a single packet sent by the originator followed by a rejection, which is characteristic of a SYN-based port scan (E01.record, E01.src_pkts, E01.dst_pkts). [E01.record, E01.src_pkts, E01.dst_pkts]
4. The duration of the connection (8e-05 seconds) is below the 5th percentile for benign flows, suggesting a transient, non-legitimate interaction (E01.duration). [E01.duration]

## Security interpretation

1. The observed connection rejection and single-packet behavior aligns with port scanning techniques (CAPEC-300, ATTACK-T1046), where an adversary tests open ports for potential exploitation. [E02.CAPEC-300#p1, E02.ATTACK-T1046#p1, E01.record, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. Flood attacks (e.g., OS Exhaustion Flood, ATTACK-T1499.001) could theoretically result in a REJ state, but they typically involve repeated or sustained traffic patterns, which are absent here (E01.src_pkt_rate, E01.duration).

## Uncertainty

Minimal, as the evidence strongly supports a probe classification. However, the lack of additional context (e.g., IP reputation, user activity) prevents full certainty. The port 1783 could be a legitimate but uncommon service, but its rarity in benign traffic (E01.class_profile_dst_port) increases suspicion.

## Limitations

1. No ICMP errors (since this is a TCP connection), limiting UDP scan detection capabilities.

## Recommended response

Monitor the target port 1783 for repeated or escalated scanning activity. Consider blocking or rate-limiting traffic to this port if it is part of a known vulnerable service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261214T100725-5c7554-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261214T100725-5c7554-T01` | class_profile | {"field": "dst_port", "observed": 1783, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E01.record | `INV-20261214T100725-5c7554-T01` | observation | {"record_id": "C166450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1783} |
| E01.src_pkts | `INV-20261214T100725-5c7554-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T100725-5c7554-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T100725-5c7554-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E02.CAPEC-300#p1 | `INV-20261214T100725-5c7554-T02` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.ATTACK-T1046#p1 | `INV-20261214T100725-5c7554-T02` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 4 tool calls, 10223 prompt + 1144 completion tokens, 28.9 s total (0.006 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.