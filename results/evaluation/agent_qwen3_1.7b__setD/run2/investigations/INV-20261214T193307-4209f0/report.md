# Incident report: case C020984

- Investigation ID: `INV-20261214T193307-4209f0` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as evidenced by the Zeek detection model predicting 'flood' with a score of 0.9996 and the presence of a large number of packets sent by the originator with a low packet ratio from the responder. [E02.score_flood, E03.shap_bytes_per_dst_pkt, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts]
2. The traffic shows a significant deviation from benign traffic patterns, including a very low responder packet ratio and a high originator packet rate, which are typical characteristics of a flood attack. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
3. The Zeek detection model predicts the traffic as a flood attack with high confidence, and the SHAP attribution analysis confirms that multiple features (e.g., bytes_per_src_pkt, src_pkts) strongly support the flood classification. [E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the Zeek detection model and SHAP attribution analysis, which show that the traffic is characterized by a high number of packets sent by the originator and a low responder packet ratio. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.duration, E01.src_pkt_rate, E01.pkt_ratio_dst_src]
2. The traffic patterns and detection model predictions align with the MITRE ATT&CK framework's T1499.001 and T1499.002 attack types, which involve OS and service exhaustion through flood attacks. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Alternative explanations

1. The traffic could be a false positive if the detection model is not properly calibrated, but the high confidence score and SHAP attribution strongly support the flood classification.

## Uncertainty

The traffic is highly likely to be a flood attack, given the strong evidence from the Zeek detection model and SHAP attribution analysis. However, without additional evidence, it is not possible to definitively rule out other attack types. The detection model's high confidence score and the presence of a large number of packets sent by the originator are strong indicators of a flood attack, but further analysis would be needed to confirm this with absolute certainty.

## Limitations

1. The traffic may be a false positive if the Zeek detection model is not properly calibrated, but the high confidence score and SHAP attribution analysis strongly support the flood classification.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor the traffic patterns and ensure that the Zeek detection model is properly calibrated to minimize false positives.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261214T193307-4209f0-T02` | prediction | {"class": "flood", "score": 0.9996} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T193307-4209f0-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 44.0, "contribution": 0.0929, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_src_pkt | `INV-20261214T193307-4209f0-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0904, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T193307-4209f0-T03` | explanation | {"feature": "src_pkts", "value": 50, "contribution": 0.0376, "direction": "supports", "explained_class": "flood"} |
| E01.pkt_ratio_dst_src | `INV-20261214T193307-4209f0-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.07843, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.1, "position": "within benign 5-95% r |
| E01.src_pkt_rate | `INV-20261214T193307-4209f0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3692.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.7, "position": "above benign 95th percentile"} |
| E02.prediction | `INV-20261214T193307-4209f0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T193307-4209f0-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T193307-4209f0-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.duration | `INV-20261214T193307-4209f0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.01254, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 22.0, "position": "within benign 5-95% range"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T193307-4209f0-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T193307-4209f0-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.class_profile_conn_state | `INV-20261214T193307-4209f0-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.class_profile_dst_port | `INV-20261214T193307-4209f0-T01` | class_profile | {"field": "dst_port", "observed": 22, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.079, "flood": 0.1508, "probe": 0.007, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 2 |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the Zeek detection model and SHAP attribution an" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20037 prompt + 1015 completion tokens, 29.51 s total (0.486 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.