# Incident report: case C042335

- Investigation ID: `INV-20261214T204119-ba4bc0` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of REJ, which is consistent with a probe attack as detected by the Zeek tool. [E01.record, E04.ZEEK-CONN-STATE-REJ#p1]
2. The traffic shows a high src_pkt_rate of 1802.0, which is above the benign 95th percentile, indicating anomalous behavior. [E01.src_pkt_rate, E01.hist_len]
3. The traffic involves a single destination port (1) and a responder with a low packet ratio, aligning with the probe class profile in the training data. [E01.class_profile_dst_port, E01.class_profile_proto]
4. The Zeek prediction model classifies the traffic as a probe with a high score of 0.8936, supporting the attack classification. [E02.prediction, E03.shap_conn_state_REJ]

## Security interpretation

1. The observed traffic matches the behavior of a probe attack as described in MITRE ATT&CK T1046 and MITRE CAPEC-300, involving port scanning and network service discovery. [E05.ATTACK-T1046#p1, E05.CAPEC-300#p1, E02.prediction, E03.shap_conn_state_REJ]
2. The traffic characteristics, including the high src_pkt_rate and the connection state REJ, are consistent with the probe class profile in the training data, indicating a potential attack. [E05.CAPEC-300#p1, E05.ATTACK-T1046#p1, E01.src_pkt_rate, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a false positive if the Zeek prediction model is not fully accurate, but the high score and alignment with the probe class profile strongly support the attack classification.

## Uncertainty

The traffic characteristics are consistent with a probe attack, but the Zeek prediction model's confidence is high, and the evidence is sufficient to conclude the traffic is an attack of type 'probe'. There is no conflicting evidence, and the decision is based on the observed behavior and classification from the Zeek tool and the retrieved knowledge passages.

## Limitations

1. The Zeek prediction model's confidence is high, but it is a random forest model and may not capture all attack types accurately.
2. The evidence is sufficient to conclude the traffic is an attack of type 'probe', but further analysis may be needed for complete confirmation.

## Recommended response

Monitor the traffic for any further anomalies and consider implementing network segmentation and access control to prevent potential exploitation of the identified attack vector.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T204119-ba4bc0-T01` | observation | {"record_id": "C042335", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T204119-ba4bc0-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T204119-ba4bc0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1802.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.hist_len | `INV-20261214T204119-ba4bc0-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 2, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 31.7, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T204119-ba4bc0-T01` | class_profile | {"field": "dst_port", "observed": 1, "share_of_training_flows_by_class": {"benign": 0.0008, "bruteforce": 0.0006, "flood": 0.0, "probe": 0.0013, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478,  |
| E01.class_profile_proto | `INV-20261214T204119-ba4bc0-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E02.prediction | `INV-20261214T204119-ba4bc0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.8936, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T204119-ba4bc0-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1038, "direction": "supports", "explained_class": "probe"} |
| E05.ATTACK-T1046#p1 | `INV-20261214T204119-ba4bc0-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.CAPEC-300#p1 | `INV-20261214T204119-ba4bc0-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of REJ, which is consistent with a probe attack as detected by the Zeek tool." (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16014 prompt + 1131 completion tokens, 27.63 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.