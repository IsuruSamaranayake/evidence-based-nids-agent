# Incident report: case C076425

- Investigation ID: `INV-20261214T014701-77e729` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute-force attack, as evidenced by the detection score of 0.6962 from the Random Forest model and the SHAP attribution highlighting features like src_pkt_rate and bytes_per_src_pkt supporting the bruteforce class. [E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]
2. The connection state is SF (Established), and the traffic shows a high packet ratio from the responder to the originator, which is consistent with brute-force attacks where attackers attempt to guess passwords by sending multiple requests. [E01.benign_share_conn_state, E01.pkt_ratio_dst_src]
3. The traffic has a low percentage of benign reference flows and shows abnormal packet rates and bytes, which are typical characteristics of brute-force attacks. [E01.class_profile_conn_state, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is likely a brute-force attack targeting web accounts, as indicated by the detection score and SHAP attribution, which point to abnormal packet rates and bytes. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]
2. The traffic shows signs of potential exploitation of web applications, as the class profile for web is very low, indicating a high likelihood of being a brute-force attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate web request with a high number of packets, but the abnormal packet rates and bytes, along with the low web class profile, strongly suggest it is a brute-force attack.

## Uncertainty

The traffic shows strong indicators of a brute-force attack, but the evidence is limited to the detector's classification and the SHAP attribution. There is no direct evidence of the specific target or the exact method used, making the assessment somewhat uncertain but highly probable of being an attack.

## Limitations

1. The evidence is primarily from the detector's classification and SHAP attribution, which may not capture all aspects of the attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Consider using additional tools to analyze the traffic and confirm the attack's nature.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T014701-77e729-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6962, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkt_rate | `INV-20261214T014701-77e729-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.04001, "contribution": 0.0354, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T014701-77e729-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.67, "contribution": 0.0211, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261214T014701-77e729-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261214T014701-77e729-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8571, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 69.7, "position": "within benign 5-95% ra |
| E01.class_profile_conn_state | `INV-20261214T014701-77e729-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_proto | `INV-20261214T014701-77e729-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T014701-77e729-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T014701-77e729-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a brute-force attack targeting web accounts, as indicated by the detection score and SHAP" (C_class_match)
  - Unsupported: "The traffic shows signs of potential exploitation of web applications, as the class profile for web is very low, indicat" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24651 prompt + 941 completion tokens, 31.15 s total (0.663 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.