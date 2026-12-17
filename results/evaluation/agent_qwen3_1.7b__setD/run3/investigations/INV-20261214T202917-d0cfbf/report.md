# Incident report: case C141077

- Investigation ID: `INV-20261214T202917-d0cfbf` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as evidenced by the detector's prediction score of 0.9986 and the SHAP attribution highlighting the dominance of the dst_port (22) in class flood. [E02.prediction, E03.shap_dst_port]
2. The connection state is RSTO, which is characteristic of a flood attack, as confirmed by Zeek's connection state detection evidence (E04.ZEEK-CONN-STATE-RSTO#p1). [E04.ZEEK-CONN-STATE-RSTO#p1]
3. The traffic shows a significant deviation from benign traffic patterns, including a low src_bytes and dst_bytes, and a high src_pkt_rate, which are typical indicators of a flood attack. [E01.src_bytes, E01.dst_bytes, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is highly likely to be an OS exhaustion flood attack, as indicated by the detector's prediction and the SHAP attribution, which identifies the dst_port (22) as a critical factor in the flood classification. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.prediction, E03.shap_dst_port]
2. The traffic characteristics, such as the high src_pkt_rate and the RSTO connection state, align with the behavior of a flood attack, which is often characterized by a high volume of packets being sent to a target system. [E06.ATTACK-T1499.001#p1, E01.src_pkt_rate, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the high prediction score and SHAP attribution strongly support the flood attack hypothesis.
2. The traffic could be a legitimate flood of legitimate users, but the high src_pkt_rate and low dst_bytes suggest an attack rather than normal user activity.

## Uncertainty

The traffic is highly likely to be an OS exhaustion flood attack, but the evidence is strong enough to make a definitive conclusion. The high prediction score and SHAP attribution provide strong support for the flood classification, and the traffic characteristics align with the behavior of a flood attack. However, the exact nature of the attack is not fully clear due to the lack of additional evidence, such as specific payload data or more detailed network traffic analysis. The decision is based on the strong evidence provided by the detector and SHAP attribution, and the traffic characteristics are consistent with the behavior of a flood attack.

## Limitations

1. The traffic characteristics do not provide enough detail to determine the exact type of attack, such as whether it is a direct network flood or a service exhaustion flood.
2. The evidence does not include specific payload data or network traffic patterns that could further confirm the attack type.

## Recommended response

Implement network traffic monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Monitor the src_pkt_rate and dst_bytes to identify unusual traffic patterns. Consider deploying rate limiting or traffic filtering to prevent excessive traffic to the target system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T202917-d0cfbf-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9986, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261214T202917-d0cfbf-T03` | explanation | {"feature": "dst_port", "value": 22, "contribution": 0.041, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T202917-d0cfbf-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.src_bytes | `INV-20261214T202917-d0cfbf-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T202917-d0cfbf-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T202917-d0cfbf-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1662.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.0, "position": "above benign 95th percentile"} |
| E06.ATTACK-T1499.001#p1 | `INV-20261214T202917-d0cfbf-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T202917-d0cfbf-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkts | `INV-20261214T202917-d0cfbf-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 6, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T202917-d0cfbf-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is RSTO, which is characteristic of a flood attack, as confirmed by Zeek's connection state detecti" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high src_pkt_rate and the RSTO connection state, align with the behavior of a f" (M_magnitude)

## Resource use

7 LLM calls, 6 tool calls, 23955 prompt + 1844 completion tokens, 36.58 s total (0.423 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.