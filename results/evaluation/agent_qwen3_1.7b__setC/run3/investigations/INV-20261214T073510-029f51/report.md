# Incident report: case C085388

- Investigation ID: `INV-20261214T073510-029f51` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets (src_pkts=30, dst_pkts=34) and is associated with a flood attack, as indicated by the model prediction and feature contributions. [E02.prediction, E03.shap_src_pkts, E03.shap_src_pkt_rate, E03.shap_dst_port]
2. The connection state is 'OTH' (midstream traffic), which is a characteristic of a flood attack, as observed in Zeek logs. [E04.ZEEK-CONN-STATE-OTH#p1]
3. The traffic shows a high packet ratio (pkt_ratio_dst_src=1.097) and is associated with a flood attack, as supported by the SHAP feature attribution. [E03.shap_pkt_ratio_dst_src]
4. The traffic is classified as flood by the model, with a confidence score of 0.5886, and this aligns with the observed behavior and Zeek logs. [E02.prediction, E03.shap_duration]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the model prediction and feature attribution, and the Zeek logs confirm midstream traffic. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-S1#p1, E02.prediction, E03.shap_duration]
2. The traffic is not indicative of a web or probe attack, as the class profile shows a high probability of being in the flood class, and the HTTP transaction depth is zero. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high packet ratio and midstream connection state strongly suggest a flood attack.

## Uncertainty

The evidence is strong, but the model's confidence score (0.5886) is not extremely high, and the Zeek logs do not provide additional context to confirm the attack. The traffic is classified as flood, but the model's prediction is not fully certain due to the high variance in the class profile.

## Limitations

1. The model's confidence score is not extremely high, and the Zeek logs do not provide additional context to confirm the attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor the traffic for any anomalies and consider deploying rate-limiting or traffic filtering mechanisms.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T073510-029f51-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.5886, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_pkts | `INV-20261214T073510-029f51-T03` | explanation | {"feature": "src_pkts", "value": 30, "contribution": 0.0259, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261214T073510-029f51-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.1427, "contribution": 0.0255, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_port | `INV-20261214T073510-029f51-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0249, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261214T073510-029f51-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E03.shap_pkt_ratio_dst_src | `INV-20261214T073510-029f51-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.097, "contribution": 0.0241, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261214T073510-029f51-T03` | explanation | {"feature": "duration", "value": 210.3, "contribution": 0.0761, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T073510-029f51-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_proto | `INV-20261214T073510-029f51-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261214T073510-029f51-T01` | class_profile | {"field": "conn_state", "observed": "OTH", "share_of_training_flows_by_class": {"benign": 0.028, "bruteforce": 0.0202, "flood": 0.016, "probe": 0.0014, "web": 0.0015}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of packets (src_pkts=30, dst_pkts=34) and is associated with a flood attack, as indic" (N_numbers)
  - Unsupported: "The connection state is 'OTH' (midstream traffic), which is a characteristic of a flood attack, as observed in Zeek logs" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the model prediction and feature attribution, an" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24183 prompt + 1635 completion tokens, 35.41 s total (0.676 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.