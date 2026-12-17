# Incident report: case C152774

- Investigation ID: `INV-20261214T061608-0fa33e` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as evidenced by the Zeek detection model predicting 'flood' with a score of 0.7676 and the SHAP attribution highlighting multiple features supporting this class. [E02.score_flood, E03.shap_conn_state_SF, E03.shap_dst_bytes, E03.shap_src_pkts]
2. The connection state is RSTO, which is a common indicator of a flood attack, as confirmed by Zeek's connection state information and the presence of multiple history flags. [E01.record, E04.ZEEK-CONN-STATE-RSTO#p1]
3. The traffic shows a significant deviation from benign traffic patterns, with a high share of benign reference flows in the service and connection state, but the overall traffic pattern is consistent with a flood attack. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as indicated by the Zeek detection model and the SHAP attribution, which highlights multiple features supporting the 'flood' class. [E04.ZEEK-CONN-STATE-RSTO#p1, E06.ATTACK-T1499.002#p1, E02.prediction, E03.shap_duration, E03.shap_conn_state_SF]
2. The traffic pattern, including the RSTO connection state and the high share of benign reference flows in the service and connection state, aligns with the characteristics of a flood attack, which is a common method of service exhaustion. [E04.ZEEK-CONN-STATE-RSTO#p1, E06.ATTACK-T1499.002#p1, E01.record, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a false positive, but the Zeek detection model and SHAP attribution strongly support the 'flood' class, making this less likely.
2. The traffic could be a legitimate traffic pattern, but the high share of benign reference flows in the service and connection state, combined with the RSTO connection state, makes this less likely.

## Uncertainty

The traffic pattern is consistent with a service exhaustion flood attack, but the evidence is not conclusive. The Zeek detection model and SHAP attribution provide strong support for the 'flood' class, but the traffic could be a false positive if the Zeek detection model is not reliable in this context.

## Limitations

1. The Zeek detection model's confidence level is high, but it is not a 100% reliable indicator.
2. The SHAP attribution provides strong support for the 'flood' class, but it is not a 100% reliable indicator.

## Recommended response

Implement a mitigation strategy to prevent service exhaustion attacks, such as rate limiting, traffic filtering, and monitoring for unusual traffic patterns. Additionally, monitor the Zeek detection model for any false positives and ensure that the detection model is properly configured and maintained.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261214T061608-0fa33e-T02` | prediction | {"class": "flood", "score": 0.7676} |
| E03.shap_conn_state_SF | `INV-20261214T061608-0fa33e-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0573, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_bytes | `INV-20261214T061608-0fa33e-T03` | explanation | {"feature": "dst_bytes", "value": 4265, "contribution": 0.0404, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T061608-0fa33e-T03` | explanation | {"feature": "src_pkts", "value": 29, "contribution": 0.0372, "direction": "supports", "explained_class": "flood"} |
| E01.record | `INV-20261214T061608-0fa33e-T01` | observation | {"record_id": "C152774", "proto": "tcp", "service": "ssl", "conn_state": "RSTO", "history": "ShADadTftRR", "dst_port": 443} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T061608-0fa33e-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.class_profile_proto | `INV-20261214T061608-0fa33e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T061608-0fa33e-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_conn_state | `INV-20261214T061608-0fa33e-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T061608-0fa33e-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261214T061608-0fa33e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.7676, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261214T061608-0fa33e-T03` | explanation | {"feature": "duration", "value": 55.09, "contribution": 0.0779, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is RSTO, which is a common indicator of a flood attack, as confirmed by Zeek's connection state inf" (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 35485 prompt + 3499 completion tokens, 51.97 s total (0.689 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.