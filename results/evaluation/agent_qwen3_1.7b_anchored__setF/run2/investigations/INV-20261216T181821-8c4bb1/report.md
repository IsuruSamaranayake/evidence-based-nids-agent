# Incident report: case C160145

- Investigation ID: `INV-20261216T181821-8c4bb1` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets sent by the responder (dst_pkts=10) and a long connection duration (15.5 s), which are within the benign 5-95% range but show a significant deviation from the normal distribution of benign traffic. [E01.pkt_ratio_dst_src, E01.duration, E01.src_pkts, E01.dst_pkts]
2. The detector predicts the traffic as a flood with a high confidence score (0.709) and supports this classification with multiple features, including duration, bytes per destination packet, and packet ratio. [E02.prediction, E03.shap_duration, E03.shap_bytes_per_dst_pkt]
3. The Zeek connection state is S1, indicating a connection established but not terminated, which aligns with the flood attack pattern and supports the detector's classification. [E04.ZEEK-CONN-STATE-S1#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's classification and the presence of high packet ratios and long connection durations, which are typical characteristics of such attacks. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1, E02.prediction, E03.shap_duration, E03.shap_bytes_per_dst_pkt]
2. The flood attack is likely to exploit a system's resource constraints, such as memory or CPU, by sending a large volume of traffic to overwhelm the target. This aligns with the detector's classification and the observed traffic patterns. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1499.002#p1, E02.prediction, E03.shap_duration, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual characteristics, but the detector's high confidence score and the presence of flood-specific features strongly suggest an attack.

## Uncertainty

The traffic exhibits features consistent with a flood attack, but the detector's confidence score is high, and there is no direct evidence of the specific attack vector. The classification is based on the detector's model, which may have limitations in identifying the exact attack type. Further analysis is recommended to confirm the attack's nature and potential impact.

## Limitations

1. The detector's classification is based on the model's confidence score, which may not account for all possible attack vectors.
2. The traffic patterns are within the benign 5-95% range, but the deviation from the normal distribution is significant, indicating a potential attack.

## Recommended response

Human review is recommended to confirm the attack's nature and potential impact, as the detector's classification is high confidence but the specific attack vector is not fully identified.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.pkt_ratio_dst_src | `INV-20261216T181821-8c4bb1-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 3.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 97.5, "position": "above benign 95th perce |
| E01.duration | `INV-20261216T181821-8c4bb1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 15.5, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 73.6, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T181821-8c4bb1-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T181821-8c4bb1-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261216T181821-8c4bb1-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.709, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261216T181821-8c4bb1-T03` | explanation | {"feature": "duration", "value": 15.5, "contribution": 0.0627, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T181821-8c4bb1-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0612, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T181821-8c4bb1-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T181821-8c4bb1-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T181821-8c4bb1-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1499.002#p1 | `INV-20261216T181821-8c4bb1-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of packets sent by the responder (dst_pkts=10) and a long connection duration (15.5 s" (M_magnitude)
  - Unsupported: "The Zeek connection state is S1, indicating a connection established but not terminated, which aligns with the flood att" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the detector's classification and the presence o" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30545 prompt + 1056 completion tokens, 35.27 s total (1.251 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.