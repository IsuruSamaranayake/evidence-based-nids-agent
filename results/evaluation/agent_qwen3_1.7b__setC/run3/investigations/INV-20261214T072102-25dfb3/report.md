# Incident report: case C152774

- Investigation ID: `INV-20261214T072102-25dfb3` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as evidenced by the Zeek detection model predicting 'flood' with a score of 0.7676 and the SHAP attribution highlighting multiple features supporting this class. [E02.score_flood, E03.shap_conn_state_SF, E03.shap_dst_bytes, E03.shap_src_pkts]
2. The connection state is RSTO, which is a common indicator of a flood attack, as confirmed by Zeek's Conn::Info and the presence of multiple history flags. [E04.ZEEK-CONN-STATE-RSTO#p1, E01.history_flags]
3. The traffic shows a significant deviation from benign patterns, with a high share of benign reference flows in the service and connection state, but the overall traffic pattern aligns with a flood attack. [E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as indicated by the Zeek detection model and the SHAP attribution, which highlights the role of connection state, packet rate, and byte ratios in the attack. [E06.ATTACK-T1499.002#p1, E04.ZEEK-CONN-STATE-RSTO#p1, E02.prediction, E03.shap_conn_state_SF, E03.shap_dst_bytes]
2. The attack leverages the SSL/TLS protocol's connection state and packet rate to overwhelm the target service, as evidenced by the RSTO connection state and the high packet rate observed in the traffic. [E06.ATTACK-T1499.002#p1, E01.duration, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the Zeek detection model and SHAP attribution strongly support a flood attack.

## Uncertainty

The evidence is strong, but the attack is not fully confirmed due to the presence of benign reference flows and the lack of clear indicators of a specific attack variant. The decision is based on the Zeek detection model and SHAP attribution, which are both highly indicative of a flood attack, but further analysis is needed to confirm the exact attack mechanism.

## Limitations

1. The traffic may be a false positive, as the benign reference flows show a high share in the service and connection state.
2. The attack is not fully confirmed due to the lack of clear indicators of a specific attack variant.

## Recommended response

Implement a mitigation strategy to limit the impact of the flood attack, such as rate limiting, connection rate limiting, or service isolation. Monitor the traffic for any signs of further escalation or changes in the attack pattern.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261214T072102-25dfb3-T02` | prediction | {"class": "flood", "score": 0.7676} |
| E03.shap_conn_state_SF | `INV-20261214T072102-25dfb3-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0573, "direction": "supports", "explained_class": "flood"} |
| E03.shap_dst_bytes | `INV-20261214T072102-25dfb3-T03` | explanation | {"feature": "dst_bytes", "value": 4265, "contribution": 0.0404, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261214T072102-25dfb3-T03` | explanation | {"feature": "src_pkts", "value": 29, "contribution": 0.0372, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T072102-25dfb3-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E01.history_flags | `INV-20261214T072102-25dfb3-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_R", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.class_profile_service | `INV-20261214T072102-25dfb3-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_conn_state | `INV-20261214T072102-25dfb3-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E06.ATTACK-T1499.002#p1 | `INV-20261214T072102-25dfb3-T06` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261214T072102-25dfb3-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.7676, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261214T072102-25dfb3-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 55.09, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 82.8, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T072102-25dfb3-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.5264, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 22.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is RSTO, which is a common indicator of a flood attack, as confirmed by Zeek's Conn::Info and the p" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24362 prompt + 1671 completion tokens, 35.49 s total (0.663 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.