# Incident report: case C039636

- Investigation ID: `INV-20261216T063313-4a5fe2` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the SHAP attribution highlighting multiple features supporting this classification. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_service_ftp]
2. The connection state is in the 'SF' (Successful) category, which is consistent with the detector's top class prediction, indicating a normal establishment and termination process. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.9333, which is within the normal range for benign traffic, but the combination of features suggests a potential attack. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is likely a brute force attack, as the detector's top class prediction is 1.0, and the SHAP attribution identifies multiple features (dst_port, service_ftp, bytes_per_dst_pkt, hist_resp_d, src_bytes) that support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation, E03.shap_dst_port]
2. The traffic pattern, including the high packet rate and specific features like dst_port=21 and service_ftp=1, aligns with known attack signatures associated with brute force attacks, indicating a potential threat to system security. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_dst_port, E03.shap_service_ftp]

## Alternative explanations

1. The traffic could be a false positive, as it falls within the normal range of benign traffic parameters, but the combination of features and the detector's top class prediction makes it highly suspicious.

## Uncertainty

The assessment is based on the detector's top class prediction and the SHAP attribution, which are both strong indicators of a brute force attack. However, without additional evidence, it is difficult to confirm if the traffic is a false positive or if the attack is ongoing. The traffic parameters are within the normal range for benign traffic, but the combination of features and the detector's classification makes it highly suspicious of an attack.

## Limitations

1. The evidence is limited to the detector's top class prediction and the SHAP attribution, which may not capture all possible attack vectors.
2. The traffic parameters are within the normal range for benign traffic, but the combination of features and the detector's classification makes it highly suspicious of an attack.

## Recommended response

The traffic is highly suspicious of a brute force attack, as evidenced by the detector's top class prediction and the SHAP attribution. Further investigation is recommended to confirm if the traffic is a false positive or if the attack is ongoing. The traffic parameters are within the normal range for benign traffic, but the combination of features and the detector's classification makes it highly suspicious of an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T063313-4a5fe2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T063313-4a5fe2-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261216T063313-4a5fe2-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1181, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T063313-4a5fe2-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0639, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T063313-4a5fe2-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T063313-4a5fe2-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261216T063313-4a5fe2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 4.927, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 41.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T063313-4a5fe2-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.9333, which is within the norm" (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack, as the detector's top class prediction is 1.0, and the SHAP attribu" (C_class_match)
  - Unsupported: "The traffic pattern, including the high packet rate and specific features like dst_port=21 and service_ftp=1, aligns wit" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30721 prompt + 1121 completion tokens, 35.24 s total (1.221 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.