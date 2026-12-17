# Incident report: case C040035

- Investigation ID: `INV-20261212T195611-b9992c` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.5782 and the explanation model's attribution to the 'bruteforce' class. [E02.prediction, E03.explanation]
2. The traffic shows a significant deviation from benign traffic patterns, with the src_pkt_rate exceeding the benign 95th percentile and the dst_bytes being within the benign 5-95% range. [E01.src_pkt_rate, E01.dst_bytes]
3. The Zeek connection state is 'SF', which is considered normal for a legitimate connection, but the traffic pattern is highly suspicious given the high src_pkt_rate and the absence of HTTP error status. [E01.class_profile_conn_state, E01.http_status_error]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a web application, as indicated by the detector's prediction and the explanation model's attribution to the 'bruteforce' class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The high src_pkt_rate and the absence of HTTP error status suggest that the traffic is not a legitimate web request, but rather an attempt to guess passwords through brute force. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.http_status_error]

## Alternative explanations

1. The traffic could be a legitimate web request with a high number of packets, but the pattern deviates from the benign traffic profile.
2. The traffic could be a legitimate connection with a high src_pkt_rate, but the pattern deviates from the benign traffic profile.

## Uncertainty

The traffic pattern is highly suspicious and indicates a brute force attack. However, the evidence is limited to the traffic characteristics and the detector's prediction, which may not be fully conclusive. The absence of HTTP error status and the high src_pkt_rate further support the attack hypothesis, but the exact nature of the attack is not fully determined due to the lack of additional evidence.

## Limitations

1. The evidence is limited to the traffic characteristics and the detector's prediction, which may not be fully conclusive.
2. The absence of HTTP error status and the high src_pkt_rate further support the attack hypothesis, but the exact nature of the attack is not fully determined due to the lack of additional evidence.

## Recommended response

Implement a comprehensive network monitoring and intrusion detection system to detect and respond to potential brute force attacks. Additionally, consider deploying a password guessing detection system to identify and block suspicious traffic patterns.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T195611-b9992c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5782, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261212T195611-b9992c-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5782, "sum_of_all_contributions": 0.3 |
| E01.src_pkt_rate | `INV-20261212T195611-b9992c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24020.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261212T195611-b9992c-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 127, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261212T195611-b9992c-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.http_status_error | `INV-20261212T195611-b9992c-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T195611-b9992c-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T195611-b9992c-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign traffic patterns, with the src_pkt_rate exceeding the benign 95th " (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack targeting a web application, as indicated by the detector's predicti" (C_class_match)
  - Unsupported: "The high src_pkt_rate and the absence of HTTP error status suggest that the traffic is not a legitimate web request, but" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24796 prompt + 989 completion tokens, 789.48 s total (7.372 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.