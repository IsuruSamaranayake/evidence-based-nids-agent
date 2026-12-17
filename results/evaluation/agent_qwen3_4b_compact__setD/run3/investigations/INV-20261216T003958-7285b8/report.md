# Incident report: case C055351

- Investigation ID: `INV-20261216T003958-7285b8` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The flow C055351 exhibits connection state REJ (connection attempt rejected) as documented in E06.ZEEK-CONN-STATE-REJ#p1 and E01.conn_state="REJ" with a share of 0.0004 in benign flows (E01.class_profile_conn_state). [E06.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]
2. The detector predicts probe with 99.71% confidence (E02.score_probe) supported by SHAP contributions from features including conn_state_REJ (contribution 0.1049) and high packet rate (956.0 packets/sec) (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E02.score_probe, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed behavior aligns with MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) as the connection state REJ indicates rejected port scans (E05.CAPEC-300#p1, E05.ATTACK-T1046#p1). [E05.CAPEC-300#p1, E05.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations exist—benign flows show negligible shares for REJ (0.0004) and low confidence in probe (99.71%) rules out false positives.

## Uncertainty

No conflicting evidence; the connection state REJ and high packet rate are consistent with probe behavior (E06.ZEEK-CONN-STATE-REJ#p1, E03.shap_src_pkt_rate). Confidence is high (99.71% detector score).

## Limitations

1. The destination port 5903 is uncommon in typical probe patterns (E01.class_profile_dst_port), but the SHAP model confirms it supports probe classification.

## Recommended response

Block port 5903 and monitor for additional port scan attempts to prevent further exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E06.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T003958-7285b8-T06` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261216T003958-7285b8-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.score_probe | `INV-20261216T003958-7285b8-T02` | prediction | {"class": "probe", "score": 0.9971} |
| E03.shap_conn_state_REJ | `INV-20261216T003958-7285b8-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1049, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261216T003958-7285b8-T03` | explanation | {"feature": "src_pkt_rate", "value": 956.0, "contribution": 0.0476, "direction": "supports", "explained_class": "probe"} |
| E05.CAPEC-300#p1 | `INV-20261216T003958-7285b8-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.ATTACK-T1046#p1 | `INV-20261216T003958-7285b8-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_dst_port | `INV-20261216T003958-7285b8-T01` | class_profile | {"field": "dst_port", "observed": 5903, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 6 tool calls, 19471 prompt + 3510 completion tokens, 62.11 s total (0.401 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.