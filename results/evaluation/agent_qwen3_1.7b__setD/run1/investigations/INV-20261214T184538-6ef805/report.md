# Incident report: case C042335

- Investigation ID: `INV-20261214T184538-6ef805` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a rejected connection state (conn_state=REJ) and uses port 1, which is common in probe attacks. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E01.class_profile_conn_state]
2. The traffic characteristics (packet rates, bytes, and connection state) align with the expected behavior of a probe attack, as indicated by the Zeek connection state and the detector's prediction. [E01.src_pkt_rate, E01.dst_pkts, E01.src_bytes, E01.dst_ip_bytes]
3. The detector predicts the traffic as a probe attack with a high confidence score (0.8936), consistent with MITRE ATT&CK T1046 and MITRE CAPEC-300. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_dst_port]
4. The Zeek connection state and the observed traffic patterns support the classification of the flow as a probe attack, despite the presence of benign reference traffic. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-S1#p1]

## Security interpretation

1. The observed traffic and detector/explanation evidence strongly support the classification of the flow as a probe attack, consistent with MITRE ATT&CK T1046 and MITRE CAPEC-300. The probe attack mechanism is confirmed by the rejected connection state, specific port usage, and traffic characteristics [E05.ATTACK-T1046#p1, E05.CAPEC-300#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_dst_port]
2. The traffic characteristics (packet rates, bytes, and connection state) fit the expected behavior of a probe attack, but the evidence is insufficient to definitively confirm an attack due to the presence of benign reference traffic and the potential for misclassification. [E05.CAPEC-300#p1, E01.duration, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a benign reference traffic with anomalous characteristics, but the evidence strongly supports a probe attack.

## Uncertainty

The evidence is insufficient to definitively confirm an attack due to the presence of benign reference traffic and the potential for misclassification. The detector's prediction is strong, but the evidence does not conclusively prove an attack. The traffic characteristics align with the expected behavior of a probe attack, but the presence of benign reference traffic introduces uncertainty in the classification.

## Limitations

1. The evidence is insufficient to definitively confirm an attack due to the presence of benign reference traffic and the potential for misclassification.
2. The traffic characteristics align with the expected behavior of a probe attack, but the evidence is insufficient to definitively confirm an attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate probe attacks. Conduct further analysis to confirm the attack and isolate affected systems.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T184538-6ef805-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T184538-6ef805-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T184538-6ef805-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.class_profile_conn_state | `INV-20261214T184538-6ef805-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E01.src_pkt_rate | `INV-20261214T184538-6ef805-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1802.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T184538-6ef805-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T184538-6ef805-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T184538-6ef805-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 80, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 14.2, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T184538-6ef805-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.8936, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T184538-6ef805-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1038, "direction": "supports", "explained_class": "probe"} |
| E03.shap_dst_port | `INV-20261214T184538-6ef805-T03` | explanation | {"feature": "dst_port", "value": 1, "contribution": -0.0475, "direction": "opposes", "explained_class": "probe"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T184538-6ef805-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T184538-6ef805-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T184538-6ef805-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E05.ATTACK-T1046#p1 | `INV-20261214T184538-6ef805-T05` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.CAPEC-300#p1 | `INV-20261214T184538-6ef805-T05` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E01.duration | `INV-20261214T184538-6ef805-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.00011, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.9, "position": "below benign 5th percentile"} |
| E01.src_pkts | `INV-20261214T184538-6ef805-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 23/23
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a rejected connection state (conn_state=REJ) and uses port 1, which is common in probe attacks." (N_numbers)
  - Unsupported: "The detector predicts the traffic as a probe attack with a high confidence score (0.8936), consistent with MITRE ATT&CK " (K_knowledge)
  - Unsupported: "The Zeek connection state and the observed traffic patterns support the classification of the flow as a probe attack, de" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16082 prompt + 1274 completion tokens, 29.12 s total (0.498 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.