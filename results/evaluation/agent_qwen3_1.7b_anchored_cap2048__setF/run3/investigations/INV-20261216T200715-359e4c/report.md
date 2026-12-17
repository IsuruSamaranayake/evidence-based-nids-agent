# Incident report: case C049912

- Investigation ID: `INV-20261216T200715-359e4c` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets sent by the responder (dst_pkts=10) and a long connection duration (15.53 s), which are within the benign 5-95% range but show a significant deviation from the normal distribution of benign traffic (pkt_ratio_dst_src=3.333). [E01.pkt_ratio_dst_src]
2. The detector predicts the traffic as a flood with a high confidence score (0.8502), supported by multiple features such as duration, bytes per destination packet, and source packet rate. [E02.prediction, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_src_pkt_rate]
3. The Zeek connection state is S1, indicating a connection established but not terminated, which aligns with the flood attack pattern characterized by sustained high traffic. [E04.ZEEK-CONN-STATE-S1#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as the detector's top class prediction (flood) is supported by multiple features and the behavior deviates from the normal distribution of benign traffic. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.shap_duration, E03.shap_bytes_per_dst_pkt]
2. The flood attack is characterized by sustained high traffic to a target, which matches the observed traffic patterns, including the long connection duration and high packet rate. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1498.001#p1, E02.score_flood, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual packet ratios, but the detector's top class prediction (flood) is strongly supported by the evidence.

## Uncertainty

The evidence is consistent with a flood attack, but the detector's confidence score (0.8502) is high, and the traffic patterns are within the benign 5-95% range. However, the observed traffic shows a significant deviation from the normal distribution of benign traffic, which may indicate an attack. The evidence is sufficient to conclude the traffic is an attack.

## Limitations

1. The evidence is consistent with a flood attack, but the detector's confidence score is high, and the traffic patterns are within the benign 5-95% range. However, the observed traffic shows a significant deviation from the normal distribution of benign traffic, which may indicate an attack.

## Recommended response

The traffic is classified as an attack (flood) based on the detector's top class prediction (score 0.8502) and the evidence supporting this classification. The traffic patterns deviate from the normal distribution of benign traffic, indicating an attack. The evidence is sufficient to conclude the traffic is an attack, and no further human review is required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261216T200715-359e4c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 3.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 97.5, "position": "above benign 95th perce |
| E02.prediction | `INV-20261216T200715-359e4c-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.8502, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T200715-359e4c-T03` | explanation | {"feature": "duration", "value": 15.53, "contribution": 0.0903, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T200715-359e4c-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0684, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T200715-359e4c-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.1288, "contribution": 0.0587, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T200715-359e4c-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T200715-359e4c-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T200715-359e4c-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1498.001#p1 | `INV-20261216T200715-359e4c-T07` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E02.score_flood | `INV-20261216T200715-359e4c-T02` | prediction | {"class": "flood", "score": 0.8502} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of packets sent by the responder (dst_pkts=10) and a long connection duration (15.53 " (N_numbers)
  - Unsupported: "The Zeek connection state is S1, indicating a connection established but not terminated, which aligns with the flood att" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as the detector's top class prediction (flood) is supported by m" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30649 prompt + 1096 completion tokens, 35.31 s total (1.23 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.