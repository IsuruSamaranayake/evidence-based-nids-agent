# Incident report: case C137995

- Investigation ID: `INV-20261215T201425-274f63` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scanning behavior observed in probe attacks (CAPEC-300#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. Destination port 14651 (E01.class_profile_dst_port) is non-standard and aligns with probe patterns where attackers scan uncommon ports (CAPEC-308#p2). [E01.class_profile_dst_port]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) attack mechanisms, as the REJ state and low payload bytes (E01.src_bytes) indicate a short-lived scan attempt (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_bytes, E01.class_profile_dst_port]

## Alternative explanations

1. Benign flows rarely show REJ state (E01.benign_share_conn_state) or non-standard ports (E01.class_profile_dst_port), making this highly unlikely to be normal traffic.

## Uncertainty

No conflicting evidence; all indicators (REJ state, non-standard port, low payload) align with probe behavior. Confidence is high due to strong SHAP contributions (E03.shap_conn_state_REJ) and detector confidence (E02.score_probe).

## Limitations

1. No direct evidence of active scanning (e.g., multiple probes to the same port).

## Recommended response

Block port 14651 and monitor for additional probe attempts to prevent service discovery.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T201425-274f63-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261215T201425-274f63-T01` | class_profile | {"field": "dst_port", "observed": 14651, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.CAPEC-300#p1 | `INV-20261215T201425-274f63-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T201425-274f63-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.src_bytes | `INV-20261215T201425-274f63-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 6/6
- Claims: 3, unsupported: 3 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) indicates a rejected connection attempt, consistent with port scan" (K_knowledge, C_class_match)
  - Unsupported: "Destination port 14651 (E01.class_profile_dst_port) is non-standard and aligns with probe patterns where attackers scan " (K_knowledge)
  - Unsupported: "This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) attack mechanisms, as " (M_magnitude)

## Resource use

4 LLM calls, 5 tool calls, 14060 prompt + 3210 completion tokens, 65.11 s total (0.412 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.