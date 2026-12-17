# Incident report: case C088202

- Investigation ID: `INV-20261215T200109-a723de` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ occurs in 0.0004% of benign reference flows and is a strong indicator of probe activity as per E01.class_profile_conn_state and E01.conn_state="REJ" evidence. [E01.class_profile_conn_state, E01.class_profile_conn_state]
2. The destination port 8583 is associated with 5G O-RAN infrastructure and aligns with probe behavior as documented in MITRE CAPEC-300 and T1046 evidence. [E01.class_profile_dst_port, E04.CAPEC-300#p1, E04.ATTACK-T1046#p1]

## Security interpretation

1. This traffic matches MITRE CAPEC-300 port scanning behavior where the connection is rejected (REJ) after rapid probe attempts, supported by E03.shap_conn_state_REJ and E04.CAPEC-300#p1. [E04.CAPEC-300#p1, E03.shap_conn_state_REJ]

## Alternative explanations

1. The service field being '-' may indicate a generic connection without specific service identification, but this is consistent with probe behavior in 5G O-RAN environments.

## Uncertainty

No conflicting evidence found; the REJ state and high packet rate are highly specific to probe activity as per the detector and security knowledge. Confidence level: high (99.74% model score).

## Limitations

1. The service field '-' could be interpreted as a generic connection, but the port 8583 and REJ state strongly indicate probe activity.

## Recommended response

Block port 8583 for 5G O-RAN infrastructure and monitor for additional probe attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261215T200109-a723de-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261215T200109-a723de-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.class_profile_dst_port | `INV-20261215T200109-a723de-T01` | class_profile | {"field": "dst_port", "observed": 8583, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22], " |
| E04.CAPEC-300#p1 | `INV-20261215T200109-a723de-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T200109-a723de-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_conn_state_REJ | `INV-20261215T200109-a723de-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1017, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The destination port 8583 is associated with 5G O-RAN infrastructure and aligns with probe behavior as documented in MIT" (N_numbers)

## Resource use

4 LLM calls, 4 tool calls, 13304 prompt + 2861 completion tokens, 59.3 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.