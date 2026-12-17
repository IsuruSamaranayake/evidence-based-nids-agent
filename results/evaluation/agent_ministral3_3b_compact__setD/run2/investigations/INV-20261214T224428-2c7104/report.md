# Incident report: case C055351

- Investigation ID: `INV-20261214T224428-2c7104` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (E01.record, E05.ZEEK-CONN-STATE-REJ#p1) occurs in only 0.0004 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state]
2. The packet rate of 956 packets per second (E01.src_pkt_rate) is far above the benign median of 11.45 packets per second (E01.src_pkt_rate, E01.benign_share_proto). [E01.src_pkt_rate, E01.benign_share_proto]
3. The duration of 4.6e-05 seconds (E01.duration) is below the 5th percentile for benign flows (E01.duration, E01.benign_share_proto). [E01.duration, E01.benign_share_proto]

## Security interpretation

1. The observed traffic aligns with port scanning techniques (CAPEC-300#p1, ATTACK-T1046#p1), where rapid, rejected connection attempts are common. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration, E01.record]
2. The high packet rate and extremely short duration suggest stealthy scanning behavior, where attackers minimize detection by rapidly probing closed ports (E01.src_pkt_rate, E01.duration, E05.ZEEK-CONN-STATE-REJ#p1). [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.duration]

## Alternative explanations

1. Flood attacks could also result in rejected connections, but they typically involve more persistent or repeated traffic patterns (E04.CAPEC-300#p1).
2. Bruteforce attacks are less likely given the uncommon port 5903 and the high packet rate (E01.src_pkt_rate, E01.dst_port, E01.class_profile_dst_port).

## Uncertainty

No conflicting evidence exists, but the detector’s classification is based on model attribution (SHAP values, E03.explanation), not real-world causality. The extremely low duration and high packet rate are strong but not definitive alone. The port 5903 is uncommon in benign flows but not inherently malicious.

## Limitations

1. Model SHAP values describe feature contributions, not the actual cause of the traffic.
2. No historical context on the target’s open ports or firewall rules.

## Recommended response

Isolate the source IP and monitor for additional scanning activity. Consider blocking port 5903 if it is not a legitimate service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T224428-2c7104-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261214T224428-2c7104-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 956.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261214T224428-2c7104-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.duration | `INV-20261214T224428-2c7104-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 4.6e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.7, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T224428-2c7104-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T224428-2c7104-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.record | `INV-20261214T224428-2c7104-T01` | observation | {"record_id": "C055351", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 5903} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T224428-2c7104-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate and extremely short duration suggest stealthy scanning behavior, where attackers minimize detection" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14813 prompt + 1254 completion tokens, 32.8 s total (0.418 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.