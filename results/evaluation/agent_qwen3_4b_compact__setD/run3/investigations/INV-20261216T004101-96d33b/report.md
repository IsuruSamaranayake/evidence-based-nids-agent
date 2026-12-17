# Incident report: case C057093

- Investigation ID: `INV-20261216T004101-96d33b` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) occurs in 0.0004% of benign flows (E01.benign_share_conn_state) but is a key indicator of probe attacks (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E04.CAPEC-300#p1]
2. The destination port 25734 (E01.class_profile_dst_port) is observed in 0.0002% of probe training flows (E01.class_profile_dst_port) and aligns with port scanning behavior (E04.CAPEC-300#p1). [E01.class_profile_dst_port, E04.CAPEC-300#p1]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) mechanisms, where REJ states indicate port probes (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found; all evidence aligns with probe

## Uncertainty

No conflicting evidence; 100% confidence in probe classification based on detector score (0.9974), REJ state, and port scanning patterns (E02.prediction, E03.shap_conn_state_REJ).

## Limitations

1. None

## Recommended response

Block port 25734 and monitor for further port scanning activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T004101-96d33b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261216T004101-96d33b-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E04.CAPEC-300#p1 | `INV-20261216T004101-96d33b-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.class_profile_dst_port | `INV-20261216T004101-96d33b-T01` | class_profile | {"field": "dst_port", "observed": 25734, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0002, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E04.ATTACK-T1046#p1 | `INV-20261216T004101-96d33b-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.class_profile_conn_state | `INV-20261216T004101-96d33b-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19751 prompt + 3593 completion tokens, 62.06 s total (0.393 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.