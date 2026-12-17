# Incident report: case C126307

- Investigation ID: `INV-20261214T224322-a78802` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) is highly atypical for benign traffic (occurs in only 0.0004 of benign reference flows, E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The originator packet rate of 1523 packets per second exceeds the benign 95th percentile (1182.0 packets/s, E01.src_pkt_rate). [E01.src_pkt_rate]
3. The connection duration (0.000313 seconds) is below the benign 5th percentile (0.000422 seconds, E01.duration), suggesting a rapid, targeted interaction typical of scanning probes. [E01.duration]

## Security interpretation

1. The observed traffic aligns with port scanning techniques (CAPEC-300, MITRE ATT&CK T1046), where adversaries rapidly probe open ports to identify services for exploitation. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]
2. The Zeek connection state `REJ` (E05.ZEEK-CONN-STATE-REJ#p1) indicates the target explicitly rejected the connection attempt, a common response in port-scanning probes. [E05.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.src_pkts]

## Alternative explanations

1. The high packet rate and rapid duration could theoretically be misclassified as a benign high-frequency handshake (e.g., DNS), but no DNS traffic was observed (service='-' and no HTTP indicators, E01.http_trans_depth, E01.is_GET_mthd).

## Uncertainty

Minimal, but the absence of additional context (e.g., IP reputation, user activity) or multi-stage interactions prevents full confidence in the exact scanning method. The detector’s SHAP analysis (E03.explanation) confirms the probe classification is highly confident (score 0.9948), but real-world scanning may involve more nuanced patterns.

## Limitations

1. E01.dst_port=2880 is non-standard (not in top 5 benign ports for TCP, E01.class_profile_dst_port).

## Recommended response

Implement rate-limiting or firewall rules to block repeated scans on non-standard ports (e.g., 2880). Monitor for follow-up actions (e.g., credential enumeration, lateral movement) and investigate the source IP for suspicious activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224322-a78802-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224322-a78802-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T224322-a78802-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000313, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.9, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T224322-a78802-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224322-a78802-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.dst_pkts | `INV-20261214T224322-a78802-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T224322-a78802-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 80, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 14.2, "position": "within benign 5-95% range"} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224322-a78802-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261214T224322-a78802-T01` | observation | {"record_id": "C126307", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 2880} |
| E01.src_pkts | `INV-20261214T224322-a78802-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state `REJ` (E05.ZEEK-CONN-STATE-REJ#p1) indicates the target explicitly rejected the connection att" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14845 prompt + 1181 completion tokens, 32.28 s total (0.421 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.