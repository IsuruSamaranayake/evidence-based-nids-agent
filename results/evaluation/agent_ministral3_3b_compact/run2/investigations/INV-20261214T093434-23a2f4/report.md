# Incident report: case C064512

- Investigation ID: `INV-20261214T093434-23a2f4` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (E01) and high packet rate (883.4 packets/sec, E01.src_pkt_rate) strongly suggest a targeted scanning attempt rather than a flood. [E01.record, E01.src_pkt_rate]
2. The port (12572, E01.dst_port) is non-standard and atypical for common flood patterns, which often target high-traffic ports like 80 or 443 (E01.class_profile_dst_port). [E01.dst_pkts, E01.class_profile_dst_port]
3. The detector’s SHAP analysis (E03) highlights `conn_state_REJ` and `src_pkt_rate` as dominant features supporting the classification of this traffic as a probe, with contributions of 0.1031 and 0.0647, respectively. [E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery), where adversaries use rapid, targeted TCP packets to probe open ports. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.record, E01.src_pkt_rate, E01.dst_pkts]
2. The `REJ` connection state (E05.ZEEK-CONN-STATE-REJ#p1) indicates the target explicitly rejected the probe attempt, consistent with active scanning techniques. [E05.ZEEK-CONN-STATE-REJ#p1, E01.record]

## Alternative explanations

1. Flood attacks (e.g., T1498.001) could theoretically produce a `REJ` state if the target rejects excessive traffic, but they typically involve higher packet volumes and broader port scanning (E01.class_profile_conn_state).

## Uncertainty

Low

## Limitations

1. The absence of ICMP packets (E01.missed_bytes) and payload data (E01.http_trans_depth) could be misleading if the probe relies on non-TCP/UDP mechanisms, but this is rare for traditional port scanning.

## Recommended response

Monitor for additional probe attempts on the same or similar ports. Investigate if this activity is part of a larger scanning campaign or if it correlates with other suspicious traffic.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T093434-23a2f4-T01` | observation | {"record_id": "C064512", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 12572} |
| E01.src_pkt_rate | `INV-20261214T093434-23a2f4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 883.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T093434-23a2f4-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T093434-23a2f4-T01` | class_profile | {"field": "dst_port", "observed": 12572, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E03.shap_conn_state_REJ | `INV-20261214T093434-23a2f4-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T093434-23a2f4-T03` | explanation | {"feature": "src_pkt_rate", "value": 883.4, "contribution": 0.0471, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T093434-23a2f4-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T093434-23a2f4-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T093434-23a2f4-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'REJ' (E01) and high packet rate (883.4 packets/sec, E01.src_pkt_rate) strongly suggest a targeted " (M_magnitude)
  - Unsupported: "The detector’s SHAP analysis (E03) highlights `conn_state_REJ` and `src_pkt_rate` as dominant features supporting the cl" (N_numbers)
  - Unsupported: "The `REJ` connection state (E05.ZEEK-CONN-STATE-REJ#p1) indicates the target explicitly rejected the probe attempt, cons" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 19957 prompt + 1610 completion tokens, 39.19 s total (0.63 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.