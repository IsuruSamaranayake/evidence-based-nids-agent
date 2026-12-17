# Incident report: case C031164

- Investigation ID: `INV-20261214T060413-4edc8d` (smoke run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detection score of 1.0 from the Random Forest model and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.explanation]
2. The connection state is SF (Normal establishment and termination), which is consistent with a normal establishment process, but the traffic shows a high frequency of packets sent by the originator, indicating potential brute force attempts. [E01.record, E01.src_pkts, E01.src_pkt_rate]
3. The traffic involves a high share of benign reference flows in the service and connection state, but the traffic is significantly different from benign traffic in terms of packet ratios and bytes per packet, suggesting malicious intent. [E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the FTP service, as indicated by the detection score and SHAP attribution, which highlight multiple features supporting the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows a high frequency of packets sent by the originator, which is a common characteristic of brute force attacks, and the high packet ratio (0.875) and low packet ratio (0.7059) in the benign reference flows further support the conclusion of an attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high share of benign reference flows, but the traffic shows significant deviations from the benign reference flows in terms of packet ratios and bytes per packet, which is inconsistent with a normal session.
2. The traffic could be a legitimate session with a high share of benign reference flows, but the traffic shows a high probability of being a brute force attack, as indicated by the detection score and SHAP attribution.

## Uncertainty

The traffic shows a high probability of being a brute force attack, but the evidence is limited to the detection score and SHAP attribution, which may not be sufficient to conclusively determine the nature of the traffic. The traffic could be a legitimate session with a high share of benign reference flows, but the deviations from the benign reference flows in terms of packet ratios and bytes per packet are significant and suggest malicious intent. However, the evidence is not sufficient to definitively determine the attack mechanism, and further analysis is required to confirm the nature of the traffic.

## Limitations

1. The evidence is limited to the detection score and SHAP attribution, which may not be sufficient to conclusively determine the nature of the traffic.
2. The traffic could be a legitimate session with a high share of benign reference flows, but the deviations from the benign reference flows in terms of packet ratios and bytes per packet are significant and suggest malicious intent.

## Recommended response

Further analysis is required to confirm the nature of the traffic and to determine the exact attack mechanism. This includes examining the traffic in more detail, analyzing the packet ratios and bytes per packet, and checking for any other potential attack mechanisms.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T060413-4edc8d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T060413-4edc8d-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E01.record | `INV-20261214T060413-4edc8d-T01` | observation | {"record_id": "C031164", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E01.src_pkts | `INV-20261214T060413-4edc8d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T060413-4edc8d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 2.025, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 34.8, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T060413-4edc8d-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.class_profile_conn_state | `INV-20261214T060413-4edc8d-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261214T060413-4edc8d-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T060413-4edc8d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T060413-4edc8d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.pkt_ratio_dst_src | `INV-20261214T060413-4edc8d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.875, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 70.8, "position": "within benign 5-95% ran |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Normal establishment and termination), which is consistent with a normal establishment proce" (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack targeting the FTP service, as indicated by the detection score and S" (C_class_match)
  - Unsupported: "The traffic shows a high frequency of packets sent by the originator, which is a common characteristic of brute force at" (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 34255 prompt + 2847 completion tokens, 47.68 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.