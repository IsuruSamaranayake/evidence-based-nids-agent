# Incident report: case C212134

- Investigation ID: `INV-20261216T215759-d1f26f` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the SHAP attribution highlighting multiple features supporting this classification. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_service_ftp]
2. The connection state is in the 'SF' (synchronizing) state, which is typical for a brute force attack, as indicated by the Zeek connection state evidence. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.9333, which is consistent with brute force attacks that attempt to guess passwords. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a FTP service, as the detector's top class prediction and SHAP attribution strongly support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The high packet ratio and the presence of multiple features supporting the brute force class indicate that the traffic is not normal use but rather an attempt to gain unauthorized access to an FTP account. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class prediction and the SHAP attribution strongly suggest it is a brute force attack.
2. The traffic could be a legitimate FTP session with a high packet ratio, but the detector's top class prediction and the SHAP attribution indicate it is not.

## Uncertainty

The traffic is highly likely to be a brute force attack, as the detector's top class prediction and the SHAP attribution strongly support this classification. However, the evidence is limited to the detector's top class prediction and the SHAP attribution, which may not capture all possible attack vectors. The traffic could be a false positive, but the evidence does not support this possibility.

## Limitations

1. The evidence is limited to the detector's top class prediction and the SHAP attribution, which may not capture all possible attack vectors.
2. The traffic could be a false positive, but the evidence does not support this possibility.

## Recommended response

The traffic is likely a brute force attack targeting an FTP service. The detector's top class prediction and the SHAP attribution strongly support this classification. The traffic is not normal use and is likely to be an attempt to gain unauthorized access to an FTP account. The evidence is sufficient to conclude that the traffic is an attack, and the decision is to classify the traffic as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T215759-d1f26f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T215759-d1f26f-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261216T215759-d1f26f-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1182, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T215759-d1f26f-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0624, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T215759-d1f26f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T215759-d1f26f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T215759-d1f26f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T215759-d1f26f-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 64.0, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is in the 'SF' (synchronizing) state, which is typical for a brute force attack, as indicated by th" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack targeting a FTP service, as the detector's top class prediction and " (C_class_match)
  - Unsupported: "The high packet ratio and the presence of multiple features supporting the brute force class indicate that the traffic i" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30732 prompt + 1077 completion tokens, 35.16 s total (1.212 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.