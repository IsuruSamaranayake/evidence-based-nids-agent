# Incident report: case C220096

- Investigation ID: `INV-20261214T224535-0ce2bf` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 1750 packets per second exceeds the 95th percentile of benign TCP traffic (11.45 packets per second) (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The port 1685 is not present in benign reference flows (0.0 share) and is uncommon across all classes (E01.class_profile_dst_port). [E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), where rapid, targeted probes are used to enumerate open ports (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.src_pkts]
2. The Zeek connection state `REJ` indicates a rejected connection attempt, a common indicator of probing activity (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.benign_share_conn_state]

## Alternative explanations

1. No conflicting evidence suggests benign or non-probe activity; however, the extremely high packet rate and rare port (1685) could indicate a misconfigured or misclassified legitimate service probe.

## Uncertainty

Low uncertainty due to strong detector confidence (0.9932) and clear alignment with probe mechanisms. However, the absence of additional context (e.g., attacker intent or response behavior) prevents full certainty.

## Limitations

1. The model’s SHAP explanations attribute the probe classification to Zeek’s connection state and packet rate, not the real-world cause of the traffic. No further behavioral context (e.g., follow-up probes or response) is available.

## Recommended response

Isolate the source IP and monitor for additional probing activity or lateral movement. Investigate if this port (1685) is legitimate or if it was targeted for exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224535-0ce2bf-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224535-0ce2bf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_dst_port | `INV-20261214T224535-0ce2bf-T01` | class_profile | {"field": "dst_port", "observed": 1685, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261214T224535-0ce2bf-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224535-0ce2bf-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T224535-0ce2bf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T224535-0ce2bf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224535-0ce2bf-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261214T224535-0ce2bf-T01` | observation | {"record_id": "C220096", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1685} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 14743 prompt + 1105 completion tokens, 31.57 s total (0.434 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.