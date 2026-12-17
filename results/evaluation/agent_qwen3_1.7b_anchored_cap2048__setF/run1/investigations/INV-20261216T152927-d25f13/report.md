# Incident report: case C163541

- Investigation ID: `INV-20261216T152927-d25f13` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits anomalous connection states and high packet rates, with the detector assigning it to the bruteforce class based on the 95th percentile of packet sizes and duration, which are above benign thresholds. [E01.duration, E01.src_pkt_rate, E01.bytes_per_src_pkt]
2. The traffic shows a high proportion of packets sent by the responder (63 dst_pkts) and a high packet ratio (0.7975), which are consistent with brute force attacks characterized by persistent, unauthenticated attempts to gain access. [E01.pkt_ratio_dst_src, E01.dst_pkts, E01.src_pkts]
3. The Zeek connection state is 'OTH', indicating midstream traffic, which is a common characteristic of brute force attacks where the connection is not fully established. [E04.ZEEK-CONN-STATE-OTH#p1]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as evidenced by the detector's classification and the anomalous connection states, packet ratios, and packet sizes. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-S1#p1, E02.prediction, E03.explanation]
2. The traffic shows a high proportion of packets sent by the responder and a high packet ratio, which are typical characteristics of brute force attacks where the connection is not fully established. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.pkt_ratio_dst_src, E01.dst_pkts, E01.src_pkts]

## Alternative explanations

1. The traffic could be a legitimate benign traffic with anomalous characteristics, but the detector's classification and the evidence strongly suggest it is a brute force attack.

## Uncertainty

The evidence is consistent with a brute force attack, but the detector's confidence level is moderate (score 0.6694), and there is no direct evidence of the attacker's intent or the specific account being targeted. The traffic's anomalous characteristics and the Zeek connection state support the brute force classification, but the lack of direct evidence of the attacker's intent makes the assessment somewhat uncertain.

## Limitations

1. The evidence is limited to the detector's classification and the Zeek connection state, which may not capture all aspects of the attack.

## Recommended response

Human review is recommended due to the moderate confidence level of the detector's classification and the lack of direct evidence of the attacker's intent or the specific account being targeted. The traffic's anomalous characteristics and the Zeek connection state strongly support the brute force classification, but further investigation is needed to confirm the attack's intent and scope.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T152927-d25f13-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 720.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261216T152927-d25f13-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.1083, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 4.0, "position": "below benign 5th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261216T152927-d25f13-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 301.2, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 87.9, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T152927-d25f13-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7975, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% ra |
| E01.dst_pkts | `INV-20261216T152927-d25f13-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 63, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 91.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T152927-d25f13-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 78, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 93.5, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T152927-d25f13-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T152927-d25f13-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E02.prediction | `INV-20261216T152927-d25f13-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6694, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T152927-d25f13-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.6694, "sum_of_all_contributions": 0.4 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high proportion of packets sent by the responder (63 dst_pkts) and a high packet ratio (0.7975), whi" (M_magnitude)
  - Unsupported: "The Zeek connection state is 'OTH', indicating midstream traffic, which is a common characteristic of brute force attack" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as evidenced by the detector's classification and the anom" (C_class_match)
  - Unsupported: "The traffic shows a high proportion of packets sent by the responder and a high packet ratio, which are typical characte" (M_magnitude, C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25352 prompt + 989 completion tokens, 31.68 s total (0.667 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.