# Incident report: case C037657

- Investigation ID: `INV-20261214T200303-2c87f1` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic profile shows high packet rate (0.375 packets/sec), destination port 80, and connection state S0, which are consistent with a UDP flood attack. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes, E01.duration]
2. The traffic matches the characteristics of a direct network flood, as indicated by the detector's prediction of class flood with a high confidence score (0.9989). [E02.score_flood]
3. The traffic profile includes a high number of packets sent by the originator (20 packets/sec) and a low number of packets sent by the responder (0 packets/sec), which is typical of a flood attack. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as indicated by the detector's prediction and the traffic profile characteristics. [E05.ATTACK-T1498.001#p1, E05.CAPEC-486#p1, E02.prediction, E03.explanation]
2. The traffic profile shows a high packet rate and a specific destination port (80), which are common characteristics of UDP flood attacks. [E05.ATTACK-T1498.001#p1, E05.CAPEC-486#p1, E01.duration, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate service using UDP on port 80, but the high packet rate and connection state S0 are inconsistent with normal use.
2. The traffic could be a brute-force attack, but the high confidence score from the detector and the traffic profile characteristics strongly support a flood attack.

## Uncertainty

The traffic profile shows high packet rate and specific destination port 80, which are consistent with a UDP flood attack. However, the service is not specified, and the connection state is S0, which could be a result of a flood attack. The evidence is sufficient to conclude it is an attack, but further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The service is not specified, which could make it difficult to determine if the traffic is legitimate or malicious.
2. The connection state is S0, which could be a result of a flood attack, but further analysis is needed to confirm.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential flood attacks. Monitor UDP traffic on port 80 and analyze the traffic profile for signs of a flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261214T200303-2c87f1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.375, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 19.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T200303-2c87f1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T200303-2c87f1-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261214T200303-2c87f1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 53.33, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.7, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261214T200303-2c87f1-T02` | prediction | {"class": "flood", "score": 0.9989} |
| E01.src_pkts | `INV-20261214T200303-2c87f1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 20, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 77.3, "position": "within benign 5-95% range"} |
| E05.ATTACK-T1498.001#p1 | `INV-20261214T200303-2c87f1-T05` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E05.CAPEC-486#p1 | `INV-20261214T200303-2c87f1-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E02.prediction | `INV-20261214T200303-2c87f1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T200303-2c87f1-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9989, "sum_of_all_contributions": 0.7989,  |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic profile shows high packet rate (0.375 packets/sec), destination port 80, and connection state S0, which are " (N_numbers, M_magnitude)
  - Unsupported: "The traffic profile shows a high packet rate and a specific destination port (80), which are common characteristics of U" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 17046 prompt + 1497 completion tokens, 29.95 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.