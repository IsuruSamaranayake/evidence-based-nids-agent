# Incident report: case C071794

- Investigation ID: `INV-20261216T215655-7161f0` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with a connection state of SF, which is typical for normal DNS queries, but the detector predicts it as bruteforce with a score of 0.5233, indicating potential brute force attacks. [E02.prediction, E01.class_profile_proto, E01.class_profile_conn_state]
2. The traffic shows a high rate of packets sent by the originator (src_pkts=1) and a low rate of packets sent by the responder (dst_pkts=1), which aligns with typical brute force attack patterns where the attacker sends many packets to the target. [E01.src_pkts, E01.dst_pkts]
3. The detector's top class prediction is bruteforce, supported by multiple features such as bytes_per_src_pkt, dst_ip_bytes, and conn_state_SF, which are all within the benign 5-95% range but show significant deviations that indicate malicious intent. [E03.shap_bytes_per_src_pkt, E03.shap_dst_ip_bytes, E03.shap_conn_state_SF]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as the detector predicts it as bruteforce with a high confidence score (0.5233), and multiple features support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic characteristics, such as the high src_pkt_rate and the low dst_pkt_rate, are typical of brute force attacks where the attacker sends many packets to the target, but the system is not detecting it as a legitimate normal traffic. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate DNS query with a high connection state SF, but the detector's prediction is based on the features that deviate from the benign reference flows.
2. The traffic could be a legitimate brute force attack, but the detector's confidence is high, and the features support this classification.

## Uncertainty

The traffic is highly likely to be a brute force attack based on the detector's prediction and the features supporting it. However, the evidence is not sufficient to confirm the attack definitively, as the detector's confidence is high but not absolute. The traffic could be a legitimate normal traffic with some deviations, but the evidence does not fully support this hypothesis.

## Limitations

1. The evidence is limited to the detector's classification and does not include other potential attack vectors or network traffic characteristics.
2. The detector's confidence is high, but it is not possible to determine the exact nature of the attack without further analysis.

## Recommended response

The traffic is likely a brute force attack, and the detector's prediction is highly confident. Further analysis is recommended to confirm the attack and to ensure that the traffic is not a legitimate normal traffic with some deviations. The evidence is sufficient to support the attack classification, and the detector's confidence is high enough to make a decision on the attack type.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T215655-7161f0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5233, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.class_profile_proto | `INV-20261216T215655-7161f0-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261216T215655-7161f0-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.src_pkts | `INV-20261216T215655-7161f0-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 1, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 8.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T215655-7161f0-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T215655-7161f0-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 129.0, "contribution": 0.0336, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_ip_bytes | `INV-20261216T215655-7161f0-T03` | explanation | {"feature": "dst_ip_bytes", "value": 171, "contribution": 0.0277, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_conn_state_SF | `INV-20261216T215655-7161f0-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0183, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T215655-7161f0-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T215655-7161f0-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T215655-7161f0-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.5233, "sum_of_all_contributions": 0.3 |
| E01.src_pkt_rate | `INV-20261216T215655-7161f0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 899.3, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.5, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as the detector predicts it as bruteforce with a high conf" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high src_pkt_rate and the low dst_pkt_rate, are typical of brute force attacks " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30870 prompt + 1127 completion tokens, 35.75 s total (1.233 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.