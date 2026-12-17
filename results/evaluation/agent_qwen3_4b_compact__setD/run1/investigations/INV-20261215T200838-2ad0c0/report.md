# Incident report: case C220096

- Investigation ID: `INV-20261215T200838-2ad0c0` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 0.0004% of benign flows but 83.45% of probe flows (E01.class_profile_conn_state, E01.class_profile_dst_port). [E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The flow exhibits a very short duration (0.000143s) below the benign 5th percentile (E01.duration) and high packet rate (1750/s) above the benign 95th percentile (E01.src_pkt_rate). [E01.duration, E01.src_pkt_rate]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 (port scanning) and ATT&CK T1046 (network service discovery) where REJ states indicate rejected port probes (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. No alternative explanations found

## Uncertainty

No conflicting evidence; all indicators align with probe behavior (E02.prediction, E03.explanation). Confidence: high (0.9932 model score).

## Limitations

1. No evidence of actual service discovery or exploitation

## Recommended response

Block port 1685 and monitor for further probe activity

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T200838-2ad0c0-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T200838-2ad0c0-T01` | class_profile | {"field": "dst_port", "observed": 1685, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E01.duration | `INV-20261215T200838-2ad0c0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000143, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.2, "position": "below benign 5th percentile"} |
| E01.src_pkt_rate | `INV-20261215T200838-2ad0c0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1750.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261215T200838-2ad0c0-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T200838-2ad0c0-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow exhibits a very short duration (0.000143s) below the benign 5th percentile (E01.duration) and high packet rate " (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 19986 prompt + 3913 completion tokens, 78.42 s total (0.402 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.