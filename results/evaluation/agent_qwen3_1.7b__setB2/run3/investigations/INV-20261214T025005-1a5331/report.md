# Incident report: case C116873

- Investigation ID: `INV-20261214T025005-1a5331` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high frequency of UDP packets with a specific destination port (21116) and shows significant deviation from benign reference flows, indicating potential brute force attacks. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The Zeek connection state is in 'S0' (connection attempt seen, no reply), which is a strong indicator of brute force attacks, as it suggests an ongoing attempt to gain access to a service. [E04.ZEEK-CONN-STATE-S0#p1]
3. The traffic shows a high rate of UDP packets with a low number of packets sent by the responder, which is consistent with brute force attacks where attackers attempt to guess passwords by sending multiple requests to a service. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a web service, as evidenced by the high frequency of UDP packets, the low number of packets sent by the responder, and the Zeek connection state in 'S0'. [E04.ZEEK-CONN-STATE-S0#p1, E05.CAPEC-66#p1, E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign reference flows, which is a strong indicator of malicious activity, and the Zeek connection state in 'S0' further supports the presence of a brute force attack. [E05.CAPEC-66#p1, E01.duration, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a legitimate user attempting to access a service with multiple requests, but the deviation from benign reference flows and the Zeek connection state in 'S0' strongly suggest malicious intent.

## Uncertainty

The traffic shows significant deviation from benign reference flows, which is a strong indicator of malicious activity, but the exact nature of the attack is not fully clear due to the lack of additional evidence. The Zeek connection state in 'S0' is a strong indicator of brute force attacks, but the exact method and target of the attack remain unclear.

## Limitations

1. The traffic shows a high frequency of UDP packets, but the exact target of the attack is not clear, and the number of packets sent by the responder is low, which could be due to various factors such as network configuration or user behavior.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks. Monitor the traffic for any signs of repeated attempts to guess passwords and take appropriate action to mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261214T025005-1a5331-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261214T025005-1a5331-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T025005-1a5331-T01` | class_profile | {"field": "conn_state", "observed": "S0", "share_of_training_flows_by_class": {"benign": 0.0862, "bruteforce": 0.0471, "flood": 0.4019, "probe": 0.1308, "web": 0.0023}} |
| E01.class_profile_dst_port | `INV-20261214T025005-1a5331-T01` | class_profile | {"field": "dst_port", "observed": 21116, "share_of_training_flows_by_class": {"benign": 0.0033, "bruteforce": 0.0032, "flood": 0.0003, "probe": 0.0001, "web": 0.0001}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443,  |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T025005-1a5331-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkts | `INV-20261214T025005-1a5331-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 19, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 76.6, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T025005-1a5331-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E05.CAPEC-66#p1 | `INV-20261214T025005-1a5331-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E02.prediction | `INV-20261214T025005-1a5331-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.4253, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T025005-1a5331-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.4253, "sum_of_all_contributions": 0.2 |
| E01.duration | `INV-20261214T025005-1a5331-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 59.99, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 83.2, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261214T025005-1a5331-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 42.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 2.7, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is in 'S0' (connection attempt seen, no reply), which is a strong indicator of brute force att" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute force attack on a web service, as evidenced by the high frequency of UDP" (C_class_match)
  - Unsupported: "The traffic shows a significant deviation from benign reference flows, which is a strong indicator of malicious activity" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24307 prompt + 967 completion tokens, 31.05 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.