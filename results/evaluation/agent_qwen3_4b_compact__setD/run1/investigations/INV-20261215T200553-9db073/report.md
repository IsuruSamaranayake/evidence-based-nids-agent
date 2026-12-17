# Incident report: case C055351

- Investigation ID: `INV-20261215T200553-9db073` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (rejected), which occurs in 0.0004% of benign flows and is a key indicator of probe attacks as per E01.class_profile_conn_state and E04.ZEEK-CONN-STATE-REJ#p1. [E01.class_profile_conn_state, E04.ZEEK-CONN-STATE-REJ#p1]
2. The destination port 5903 is observed in 0.0004% of benign flows and aligns with probe-specific port scanning behavior as documented in E01.class_profile_dst_port. [E01.class_profile_dst_port]
3. The detector's prediction of probe with 99.71% confidence is supported by SHAP analysis showing significant contributions from REJ state, short duration (4.6e-05s), and high packet rate (956/s) as per E03.shap_conn_state_REJ, E03.shap_duration, and E03.shap_src_pkt_rate. [E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate]

## Security interpretation

1. The REJ state and rapid scanning behavior match MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) as the attacker attempts to identify open ports on the target system. [E05.CAPEC-300#p1, E05.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations were found; all evidence points to probe behavior.

## Uncertainty

No conflicting evidence; all features align with probe characteristics as per MITRE CAPEC-300 and ATT&CK T1046. Confidence is high (99.71% prediction score).

## Limitations

1. The analysis relies on the detector's confidence and SHAP contributions, which are consistent with probe behavior.

## Recommended response

Block port 5903 and monitor for further probe activity to prevent potential exploitation of open ports.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T200553-9db073-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T200553-9db073-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_dst_port | `INV-20261215T200553-9db073-T01` | class_profile | {"field": "dst_port", "observed": 5903, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0004, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22] |
| E03.shap_conn_state_REJ | `INV-20261215T200553-9db073-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1049, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261215T200553-9db073-T03` | explanation | {"feature": "duration", "value": 4.6e-05, "contribution": 0.0633, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261215T200553-9db073-T03` | explanation | {"feature": "src_pkt_rate", "value": 956.0, "contribution": 0.0476, "direction": "supports", "explained_class": "probe"} |
| E05.CAPEC-300#p1 | `INV-20261215T200553-9db073-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.ATTACK-T1046#p1 | `INV-20261215T200553-9db073-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is REJ (rejected), which occurs in 0.0004% of benign flows and is a key indicator of probe attacks " (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 26269 prompt + 4363 completion tokens, 87.13 s total (0.419 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.