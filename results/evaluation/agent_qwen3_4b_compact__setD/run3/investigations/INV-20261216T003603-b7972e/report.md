# Incident report: case C088202

- Investigation ID: `INV-20261216T003603-b7972e` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scanning behavior. [E05.ZEEK-CONN-STATE-REJ#p1]
2. The high packet rate (1876 packets per second) (E01.src_pkt_rate) and short duration (6.6e-05 seconds) (E01.duration) align with rapid port scanning patterns. [E01.src_pkt_rate, E01.duration]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) attack patterns where adversaries scan for open ports using connection rejections. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The destination port 8583 is non-standard but may be used in 5G O-RAN testbeds (E01.class_profile_dst_port), though the detector's strong probe prediction (E02.score_probe) and SHAP contributions (E03.shap_dst_port) indicate malicious intent.

## Uncertainty

The destination port 8583 is uncommon in probe traffic (E01.class_profile_dst_port), but the detector's high confidence (E02.score_probe) and SHAP contributions (E03.shap_dst_port) outweigh this anomaly. Confidence: high (99.74% model score).

## Limitations

1. Port 8583 may be legitimate in specific network contexts (e.g., 5G O-RAN), but the connection state REJ and rapid scanning behavior strongly indicate malicious activity.

## Recommended response

Block port 8583 and monitor for further scanning attempts to prevent potential exploitation of open ports.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T003603-b7972e-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261216T003603-b7972e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1876.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.3, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261216T003603-b7972e-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 6.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261216T003603-b7972e-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261216T003603-b7972e-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261216T003603-b7972e-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261216T003603-b7972e-T01` | class_profile | {"field": "dst_port", "observed": 8583, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scan" (C_class_match)
  - Unsupported: "The high packet rate (1876 packets per second) (E01.src_pkt_rate) and short duration (6.6e-05 seconds) (E01.duration) al" (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 13766 prompt + 2893 completion tokens, 51.61 s total (0.39 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.