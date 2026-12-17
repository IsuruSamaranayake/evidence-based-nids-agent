# Incident report: case C126307

- Investigation ID: `INV-20261216T003758-6ed0e7` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in 0.0004% of benign flows (E01.benign_share_conn_state) and is a strong indicator of port scanning attempts. [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The source packet rate of 1523 packets per second (E01.src_pkt_rate) exceeds the 95th percentile of benign flows (E01.src_pkt_rate) and aligns with probe activity. [E01.src_pkt_rate]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) as the connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) and high packet rate (E01.src_pkt_rate) indicate a port scan attempt targeting port 2880 (E01.class_profile_dst_port). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_dst_port, E01.src_pkt_rate]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; the connection state REJ and high packet rate are consistent with probe activity per security knowledge (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). Confidence is high (99.48% model score).

## Limitations

1. Port 2880 is not a standard well-known port (e.g., 22, 80, 443) but is observed in probe training data (E01.class_profile_dst_port).

## Recommended response

Block port 2880 and monitor for additional port scan attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T003758-6ed0e7-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261216T003758-6ed0e7-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261216T003758-6ed0e7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261216T003758-6ed0e7-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261216T003758-6ed0e7-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_dst_port | `INV-20261216T003758-6ed0e7-T01` | class_profile | {"field": "dst_port", "observed": 2880, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0001, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in 0.0004% of benign flows (E01.benign_share_conn_state) an" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 19489 prompt + 3724 completion tokens, 63.88 s total (0.396 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.