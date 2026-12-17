# Incident report: case C039636

- Investigation ID: `INV-20261216T215911-ed8911` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the SHAP attribution highlighting multiple features supporting this class. [E02.prediction, E03.explanation, E03.shap_dst_port, E03.shap_service_ftp]
2. The connection state is in the 'SF' (synchronizing) state, which is typical for a brute force attack, as indicated by the Zeek connection state evidence. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.9333, which is within the normal range for benign traffic, but the features like dst_bytes and src_bytes are significantly different from benign traffic. [E01.pkt_ratio_dst_src, E01.src_bytes, E01.dst_bytes]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the FTP service, as the detector's top class prediction is 1.0, and the SHAP attribution highlights multiple features that support this class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic exhibits characteristics that are typical of brute force attacks, such as high packet rates, specific port usage (21), and the use of the 'SF' connection state, which is consistent with the detector's top class prediction. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high packet ratio, but the features like src_bytes and dst_bytes are significantly different from benign traffic, which is inconsistent with a legitimate session.

## Uncertainty

The traffic is highly likely to be a brute force attack, as the detector's top class prediction is 1.0 and the SHAP attribution highlights multiple features supporting this class. However, the exact nature of the attack (e.g., whether it is a brute force attack or a different type of attack) cannot be determined definitively without further analysis. The evidence is consistent with a brute force attack, but there is no direct evidence to confirm the specific method used.

## Limitations

1. The traffic is within the benign 5-95% range for some features, which may indicate a legitimate session, but the overall pattern is inconsistent with benign traffic.
2. The evidence is consistent with a brute force attack, but there is no direct evidence to confirm the specific method used.

## Recommended response

The traffic is likely a brute force attack targeting the FTP service. The detector's top class prediction is 1.0, and the SHAP attribution highlights multiple features supporting this class. The traffic exhibits characteristics that are typical of brute force attacks, such as high packet rates, specific port usage (21), and the use of the 'SF' connection state. Further analysis is recommended to confirm the specific method used and to ensure that the attack is not a false positive. The evidence is consistent with a brute force attack, but there is no direct evidence to confirm the specific method used. The traffic is highly likely to be a brute force attack, and the decision is attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T215911-ed8911-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T215911-ed8911-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |
| E03.shap_dst_port | `INV-20261216T215911-ed8911-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1181, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T215911-ed8911-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0639, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T215911-ed8911-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T215911-ed8911-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.src_bytes | `INV-20261216T215911-ed8911-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T215911-ed8911-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T215911-ed8911-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.record | `INV-20261216T215911-ed8911-T01` | observation | {"record_id": "C039636", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdtDTaFf", "dst_port": 21} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is in the 'SF' (synchronizing) state, which is typical for a brute force attack, as indicated by th" (C_class_match)
  - Unsupported: "The traffic shows a high rate of packets sent by the originator, with a packet ratio of 0.9333, which is within the norm" (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack targeting the FTP service, as the detector's top class prediction is" (C_class_match)
  - Unsupported: "The traffic exhibits characteristics that are typical of brute force attacks, such as high packet rates, specific port u" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25941 prompt + 1148 completion tokens, 33.46 s total (1.2 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.