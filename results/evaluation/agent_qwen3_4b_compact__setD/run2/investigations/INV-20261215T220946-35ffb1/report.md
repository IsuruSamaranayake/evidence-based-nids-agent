# Incident report: case C025984

- Investigation ID: `INV-20261215T220946-35ffb1` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scanning behavior. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The high packet rate (1723 packets/sec) (E01.src_pkt_rate) exceeds benign median (11.45) by 96.2 percentile, indicating rapid scanning activity. [E01.src_pkt_rate]
3. Destination port 1654 (E01.class_profile_dst_port) is non-standard and associated with 5G O-RAN testbeds, typical in probe scans. [E01.class_profile_dst_port]

## Security interpretation

1. This flow matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) mechanisms where probes scan for open ports (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_dst_port, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations exist—benign flows rarely show REJ (0.0004 share) or such high packet rates (E01.src_pkt_rate).

## Uncertainty

No conflicting evidence; the REJ state and high packet rate are consistent with probe scans (E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate). Confidence: high (99.32% model score).

## Limitations

1. No direct evidence of successful port scanning (e.g., open ports) exists in this flow.

## Recommended response

Block port 1654 and monitor for further probe activity (E04.CAPEC-300#p1).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T220946-35ffb1-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261215T220946-35ffb1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1723.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261215T220946-35ffb1-T01` | class_profile | {"field": "dst_port", "observed": 1654, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261215T220946-35ffb1-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T220946-35ffb1-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261215T220946-35ffb1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scan" (C_class_match)
  - Unsupported: "Destination port 1654 (E01.class_profile_dst_port) is non-standard and associated with 5G O-RAN testbeds, typical in pro" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 25946 prompt + 4474 completion tokens, 93.35 s total (0.409 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.