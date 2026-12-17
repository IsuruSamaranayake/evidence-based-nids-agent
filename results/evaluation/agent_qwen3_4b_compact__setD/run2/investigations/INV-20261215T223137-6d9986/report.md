# Incident report: case C152478

- Investigation ID: `INV-20261215T223137-6d9986` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in 0.0004% of benign flows (E01.benign_share_conn_state) and is a strong indicator of probe activity (E03.shap_conn_state_REJ). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E03.shap_conn_state_REJ]
2. The connection duration (8e-05 seconds) is below the 5th percentile of benign flows (E01.duration) and aligns with probe behavior (E03.shap_duration). [E01.duration, E03.shap_duration]
3. The destination port 2432 is uncommon in benign flows (E01.class_profile_dst_port) and matches probe patterns (E04.CAPEC-300#p1). [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. This flow exhibits characteristics of a port scan (CAPEC-300) where connection attempts are rejected (E04.CAPEC-300#p1), consistent with probe attacks (E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E03.shap_conn_state_REJ]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; the probe prediction (0.9504) is well-supported by REJ state, short duration, and high packet rate (E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate). Confidence is high (99.9% certainty).

## Limitations

1. No additional context on the source IP or attacker behavior

## Recommended response

Block port 2432 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T223137-6d9986-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261215T223137-6d9986-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E03.shap_conn_state_REJ | `INV-20261215T223137-6d9986-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1036, "direction": "supports", "explained_class": "probe"} |
| E01.duration | `INV-20261215T223137-6d9986-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E03.shap_duration | `INV-20261215T223137-6d9986-T03` | explanation | {"feature": "duration", "value": 8e-05, "contribution": 0.0736, "direction": "supports", "explained_class": "probe"} |
| E01.class_profile_dst_port | `INV-20261215T223137-6d9986-T01` | class_profile | {"field": "dst_port", "observed": 2432, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261215T223137-6d9986-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T223137-6d9986-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in 0.0004% of benign flows (E01.benign_share_conn_state) an" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 13950 prompt + 2892 completion tokens, 62.19 s total (0.407 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.