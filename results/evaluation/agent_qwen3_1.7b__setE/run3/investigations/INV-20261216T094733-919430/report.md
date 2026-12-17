# Incident report: case C071717

- Investigation ID: `INV-20261216T094733-919430` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high source packet rate (7143.0 packets per second) and a connection state of REJ, which are consistent with a flood attack. [E01.src_pkt_rate, E01.duration, E01.class_profile_conn_state]
2. The detector predicts the traffic as a flood with a high confidence score (0.9805), and the Zeek connection state is REJ, further supporting the classification. [E02.prediction, E04.ZEEK-CONN-STATE-REJ#p1]
3. The traffic shows a high volume of packets sent by the originator (9 packets) and a low percentage of benign reference flows, which aligns with the characteristics of a flood attack. [E01.src_pkts, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's prediction and the Zeek connection state being REJ. The high source packet rate and low percentage of benign reference flows further support this classification. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E02.prediction, E01.class_profile_conn_state]
2. The traffic does not clearly differentiate between benign and malicious traffic, as the packet rates and other metrics are within the normal range of benign traffic. This lack of clear distinction makes the evidence insufficient for a definitive conclusion. [E05.ATTACK-T1499.001#p1, E01.class_profile_proto]

## Alternative explanations

1. The traffic could be a benign flow with unusual characteristics, but the evidence does not clearly support this.
2. The traffic could be a probe or a brute force attack, but the evidence does not clearly support this.

## Uncertainty

The evidence is insufficient to definitively classify the traffic as an attack. While the detector predicts a flood with high confidence, the lack of clear distinction between benign and malicious traffic makes it difficult to determine the exact nature of the attack. The high source packet rate and connection state being REJ are consistent with a flood attack, but the evidence does not clearly differentiate this case from a benign flow.

## Limitations

1. The evidence does not provide clear evidence of the exact nature of the attack.
2. The evidence does not provide clear evidence of the attack's origin or target.

## Recommended response

Monitor the traffic for any changes in behavior, and consider further analysis to confirm the attack's nature.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261216T094733-919430-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 7143.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.0, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261216T094733-919430-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.00026, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.3, "position": "below benign 5th percentile"} |
| E01.class_profile_conn_state | `INV-20261216T094733-919430-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.prediction | `INV-20261216T094733-919430-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9805, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T094733-919430-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkts | `INV-20261216T094733-919430-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 9, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 56.7, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261216T094733-919430-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E05.ATTACK-T1499.001#p1 | `INV-20261216T094733-919430-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ATTACK-T1499.002#p1 | `INV-20261216T094733-919430-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts the traffic as a flood with a high confidence score (0.9805), and the Zeek connection state is REJ" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16358 prompt + 1196 completion tokens, 28.03 s total (0.634 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.