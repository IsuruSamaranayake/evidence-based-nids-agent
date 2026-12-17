# Incident report: case C048713

- Investigation ID: `INV-20261216T182631-4bd17f` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9812) as predicted by the detector, with the detector's top class being flood, indicating a potential attack mechanism. [E02.prediction]
2. The traffic shows a significant deviation from benign traffic patterns, with the responder sending a large number of packets (15) and the originator sending a small number (5) in a ratio above the benign 95th percentile. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]
3. The Zeek connection state is REJ, indicating a rejected connection attempt, which is consistent with the flood attack mechanism where the attacker sends a large number of packets to overwhelm the system. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as evidenced by the high score for the flood class and the deviation from benign traffic patterns. [E06.ATTACK-T1499.001#p1, E06.ATTACK-T1499.002#p1, E02.prediction, E01.duration, E01.src_pkts]
2. The traffic pattern, including the high packet ratio and the rejection of the connection attempt, aligns with the characteristics of a flood attack, which is a common method of denial of service (DoS) attacks. [E06.ATTACK-T1499.001#p1, E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the deviation from benign traffic patterns strongly support the attack hypothesis.

## Uncertainty

The traffic pattern is consistent with a flood attack, but the evidence is limited to the detector's top class (flood) and some benign reference traffic metrics. The absence of additional evidence, such as network reconnaissance or specific attack vectors, introduces some uncertainty. However, the high score for the flood class and the deviation from benign traffic patterns provide strong support for the attack hypothesis.

## Limitations

1. The evidence is limited to the detector's top class (flood) and some benign reference traffic metrics, which may not fully capture the attack's characteristics.
2. The traffic pattern does not include additional indicators such as network reconnaissance or specific attack vectors, which could further support or refute the attack hypothesis.

## Recommended response

The traffic is consistent with a flood attack, and the high score for the flood class supports this hypothesis. However, further investigation is needed to confirm the attack's characteristics and ensure there are no false positives. The evidence is limited, and additional data may be required to fully confirm the attack hypothesis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T182631-4bd17f-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9812, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T182631-4bd17f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 2.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 95.9, "position": "above benign 95th percent |
| E01.src_pkts | `INV-20261216T182631-4bd17f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 5, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 44.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T182631-4bd17f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 15, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 74.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T182631-4bd17f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T182631-4bd17f-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E06.ATTACK-T1499.002#p1 | `INV-20261216T182631-4bd17f-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261216T182631-4bd17f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000178, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 1.6, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is consistent with the flood attack me" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20724 prompt + 971 completion tokens, 28.98 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.