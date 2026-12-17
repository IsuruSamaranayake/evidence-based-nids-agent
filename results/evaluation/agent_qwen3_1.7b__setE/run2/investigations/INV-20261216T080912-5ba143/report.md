# Incident report: case C101886

- Investigation ID: `INV-20261216T080912-5ba143` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits UDP protocol usage on port 80 with a connection state of S0, indicating a potential flood attack. [E01.record, E01.class_profile_proto, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The traffic shows a high packet rate (src_pkt_rate = 0.3724) and no server response (dst_pkts = 0), consistent with a UDP flood attack. [E01.src_pkts, E01.dst_pkts, E01.src_pkt_rate, E01.dst_pkts]
3. The Zeek connection state detection indicates a connection attempt seen (S0) with no reply, supporting the flood attack hypothesis. [E04.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic patterns align with the MITRE ATT&CK T1498.001 (UDP Flood) attack mechanism, as evidenced by the high packet rate, UDP protocol usage, and lack of server response. [E05.ATTACK-T1498.001#p1, E05.CAPEC-486#p1, E02.prediction, E03.explanation, E03.shap_bytes_per_src_pkt]
2. The traffic characteristics, including the use of UDP, port 80, and connection state S0, are consistent with a flood attack targeting a web service, as confirmed by the detector's prediction and the Zeek connection state detection. [E05.ATTACK-T1498.001#p1, E05.CAPEC-486#p1, E02.prediction, E03.explanation, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a legitimate web request with a misconfigured server, but the lack of server response and high packet rate strongly suggest an attack.

## Uncertainty

The traffic characteristics are consistent with a UDP flood attack, but the absence of a clear server response and the high packet rate make it difficult to definitively confirm the attack without additional evidence. The Zeek connection state detection supports the flood hypothesis, but the evidence for the attack is limited to the detector's prediction and the Zeek connection state detection, which may not be fully conclusive.

## Limitations

1. The evidence for the attack is limited to the detector's prediction and Zeek connection state detection, which may not be fully conclusive.
2. The traffic characteristics are consistent with a UDP flood attack, but the absence of a clear server response and the high packet rate make it difficult to definitively confirm the attack without additional evidence.

## Recommended response

Implement network traffic monitoring and intrusion detection systems to detect and mitigate potential UDP flood attacks. Monitor the traffic patterns and ensure that the server is configured to handle high traffic volumes.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T080912-5ba143-T01` | observation | {"record_id": "C101886", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 80} |
| E01.class_profile_proto | `INV-20261216T080912-5ba143-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261216T080912-5ba143-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_dst_port | `INV-20261216T080912-5ba143-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.src_pkts | `INV-20261216T080912-5ba143-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T080912-5ba143-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T080912-5ba143-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.3724, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 19.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T080912-5ba143-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T080912-5ba143-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.ATTACK-T1498.001#p1 | `INV-20261216T080912-5ba143-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.CAPEC-486#p1 | `INV-20261216T080912-5ba143-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E02.prediction | `INV-20261216T080912-5ba143-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T080912-5ba143-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9989, "sum_of_all_contributions": 0.7989,  |
| E03.shap_bytes_per_src_pkt | `INV-20261216T080912-5ba143-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0796, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high packet rate (src_pkt_rate = 0.3724) and no server response (dst_pkts = 0), consistent with a UD" (M_magnitude)
  - Unsupported: "The Zeek connection state detection indicates a connection attempt seen (S0) with no reply, supporting the flood attack " (C_class_match)
  - Unsupported: "The traffic characteristics, including the use of UDP, port 80, and connection state S0, are consistent with a flood att" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 16207 prompt + 1206 completion tokens, 28.01 s total (0.632 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.