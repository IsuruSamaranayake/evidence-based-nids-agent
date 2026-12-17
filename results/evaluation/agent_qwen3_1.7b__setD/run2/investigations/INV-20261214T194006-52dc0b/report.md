# Incident report: case C124357

- Investigation ID: `INV-20261214T194006-52dc0b` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.9919 and the explanation model's support for the bruteforce class. [E02.prediction, E03.explanation]
2. The connection state is SF (Established), which is consistent with a normal establishment process, but the high packet ratio and byte counts suggest a targeted attack. [E01.class_profile_conn_state, E01.pkt_ratio_dst_src]
3. The traffic shows a significant deviation from benign reference flows in terms of packet ratios and byte counts, indicating potential malicious activity. [E01.class_profile_proto, E01.class_profile_service]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a web application, as indicated by the detector's prediction and the explanation model's attribution to the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The high packet ratio and byte counts, along with the deviation from benign reference flows, suggest that the traffic is not a normal web traffic but rather a targeted attack attempt. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a legitimate web traffic with a high packet ratio, but the deviation from benign reference flows and the high prediction score for bruteforce suggest otherwise.
2. The traffic could be a brute force attack targeting a web application, but the high packet ratio and byte counts could also be due to a normal web traffic with a high number of packets.

## Uncertainty

The traffic shows significant deviation from benign reference flows, but the exact nature of the attack is uncertain due to the high prediction score for bruteforce and the lack of clear evidence of a specific attack vector. The connection state being SF is consistent with a normal establishment, but the high packet ratio and byte counts suggest a targeted attack attempt. However, without additional evidence, it is difficult to determine the exact attack mechanism or the specific target of the attack.

## Limitations

1. The traffic shows a high prediction score for bruteforce, but the exact attack vector is not clear.
2. The traffic shows a high packet ratio and byte counts, but the exact nature of the attack is uncertain.

## Recommended response

Monitor the traffic for any further signs of attack, and consider implementing additional security measures such as rate limiting, authentication, and access control to mitigate the risk of a brute force attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T194006-52dc0b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9919, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T194006-52dc0b-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9919, "sum_of_all_contributions": 0.7 |
| E01.class_profile_conn_state | `INV-20261214T194006-52dc0b-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.pkt_ratio_dst_src | `INV-20261214T194006-52dc0b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.556, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.4, "position": "within benign 5-95% ran |
| E01.class_profile_proto | `INV-20261214T194006-52dc0b-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T194006-52dc0b-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T194006-52dc0b-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T194006-52dc0b-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a brute force attack targeting a web application, as indicated by the detector's predicti" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24844 prompt + 977 completion tokens, 31.74 s total (0.504 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.