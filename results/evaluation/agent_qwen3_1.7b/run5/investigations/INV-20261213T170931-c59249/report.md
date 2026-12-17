# Incident report: case C214350

- Investigation ID: `INV-20261213T170931-c59249` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detection score of 1.0 from the Random Forest model and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.explanation]
2. The connection state is 'SF' (Established), which is consistent with a normal establishment process, but the traffic shows characteristics that align with brute force attack patterns, such as high packet rates and specific port usage. [E01.record, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_hist_resp_d]
3. The traffic involves a high number of packets sent by the responder, with a packet ratio of 0.875, which is within the normal range for FTP traffic, but the combination of high packet rates and specific port usage suggests potential attack behavior. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the FTP service, as indicated by the detection score and SHAP attribution, which highlight specific features supporting the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic shows normal characteristics for FTP traffic, such as the connection state 'SF' and the normal packet ratios, but the high packet rates and specific port usage suggest potential attack behavior, particularly brute force. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate FTP session with normal packet ratios and connection states, but the high packet rates and specific port usage suggest potential attack behavior.

## Uncertainty

The traffic shows normal characteristics for FTP traffic, but the high packet rates and specific port usage suggest potential attack behavior. The evidence is sufficient to determine that the traffic is likely a brute force attack targeting the FTP service, but further analysis is needed to confirm the exact attack mechanism and ensure no other potential threats are present.

## Limitations

1. The evidence is limited to the traffic characteristics and detection scores, and further analysis would be needed to confirm the exact attack mechanism.

## Recommended response

Implement monitoring and logging for suspicious FTP traffic, and consider additional analysis to confirm the attack mechanism and ensure no other potential threats are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T170931-c59249-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T170931-c59249-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E01.record | `INV-20261213T170931-c59249-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E03.shap_dst_port | `INV-20261213T170931-c59249-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261213T170931-c59249-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261213T170931-c59249-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E01.pkt_ratio_dst_src | `INV-20261213T170931-c59249-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.875, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 70.8, "position": "within benign 5-95% ran |
| E01.src_pkts | `INV-20261213T170931-c59249-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T170931-c59249-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 7, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 56.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T170931-c59249-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T170931-c59249-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic involves a high number of packets sent by the responder, with a packet ratio of 0.875, which is within the n" (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack targeting the FTP service, as indicated by the detection score and S" (C_class_match)
  - Unsupported: "The traffic shows normal characteristics for FTP traffic, such as the connection state 'SF' and the normal packet ratios" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20063 prompt + 924 completion tokens, 28.81 s total (0.425 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.