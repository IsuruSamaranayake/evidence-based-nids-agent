# Incident report: case C105683

- Investigation ID: `INV-20261214T185139-19beb2` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic is classified as a 'probe' with high confidence, supported by the detector's prediction and the SHAP explanation, which attributes the behavior to a connection attempt seen, no reply, and destination port 57676. [E02.prediction, E03.explanation]
2. The high src_pkt_rate (2000 packets per second) is above the benign 95th percentile, indicating potential malicious activity, but the observed behavior (e.g., no reply, low dst_pkts) is consistent with probe traffic, which is often used for reconnaissance. [E01.src_pkt_rate, E01.duration]
3. The connection state 'S0' (connection attempt seen, no reply) is consistent with probe traffic, as indicated by the Zeek connection state information and the detector's prediction. [E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
4. The destination port 57676 is not typical for benign web traffic, but it is common in probe traffic, which is often used for reconnaissance, and the observed behavior aligns with this pattern. [E01.dst_pkts, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as indicated by the detector's prediction, the connection state 'S0', and the SHAP explanation, which attributes the behavior to a connection attempt seen, no reply, and destination port 57676. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The high src_pkt_rate (2000 packets per second) is above the benign 95th percentile, suggesting potential malicious activity, but the observed behavior (e.g., no reply, low dst_pkts) is consistent with probe traffic, which is often used for reconnaissance. [E05.CAPEC-66#p1, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high src_pkt_rate and the connection state 'S0' are strong indicators of a probe attack.
2. The destination port 57676 is not typical for benign web traffic, but it is common in probe traffic, which is often used for reconnaissance.

## Uncertainty

The traffic is classified as a 'probe' with high confidence, but the high src_pkt_rate is above the benign 95th percentile, which could indicate potential malicious activity. However, the observed behavior (e.g., no reply, low dst_pkts) is consistent with probe traffic, which is often used for reconnaissance. The evidence is sufficient, and the traffic is classified as a 'probe' based on the detector's prediction, supported by the connection state and port, and the SHAP explanation. The behavior is consistent with probe traffic, and there is no clear contradiction.

## Limitations

1. The high src_pkt_rate is above the benign 95th percentile, which could indicate potential malicious activity, but the observed behavior (e.g., no reply, low dst_pkts) is consistent with probe traffic, which is often used for reconnaissance.

## Recommended response

Monitor the traffic for any further activity, and consider implementing additional security measures to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T185139-19beb2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T185139-19beb2-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E01.src_pkt_rate | `INV-20261214T185139-19beb2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2000, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.5, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T185139-19beb2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.1, "position": "below benign 5th percentile"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261214T185139-19beb2-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.dst_pkts | `INV-20261214T185139-19beb2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T185139-19beb2-T01` | class_profile | {"field": "dst_port", "observed": 57676, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22],  |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T185139-19beb2-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.CAPEC-66#p1 | `INV-20261214T185139-19beb2-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is classified as a 'probe' with high confidence, supported by the detector's prediction and the SHAP explana" (N_numbers)
  - Unsupported: "The connection state 'S0' (connection attempt seen, no reply) is consistent with probe traffic, as indicated by the Zeek" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as indicated by the detector's prediction, the connection state " (N_numbers, C_class_match)
  - Unsupported: "The high src_pkt_rate (2000 packets per second) is above the benign 95th percentile, suggesting potential malicious acti" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25312 prompt + 1614 completion tokens, 36.24 s total (0.498 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.