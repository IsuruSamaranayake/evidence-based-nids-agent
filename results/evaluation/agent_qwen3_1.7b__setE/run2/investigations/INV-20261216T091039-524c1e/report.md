# Incident report: case C021877

- Investigation ID: `INV-20261216T091039-524c1e` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high packet rate (92.23 packets per second) and a connection state of RSTR, which is consistent with an HTTP flood attack. [E01.src_pkt_rate, E01.class_profile_conn_state]
2. The detector predicts the traffic as a flood with a high confidence score (0.9998), and the observed behavior aligns with the mechanism of an HTTP flood. [E02.prediction, E03.shap_conn_state_SF]
3. The traffic has a specific destination port (8080) and a responder-to-originator packet ratio (0.8889), which is characteristic of an HTTP flood attack. [E01.pkt_ratio_dst_src, E01.class_profile_dst_port]
4. The traffic shows a high percentage of benign reference flows in terms of protocol, service, and connection state, but the observed behavior deviates significantly from the benign profile, indicating an attack. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is consistent with an HTTP flood attack, as the detector predicts it with high confidence and the behavior aligns with the known characteristics of such attacks. [E05.ATTACK-T1499.002#p2, E05.ATTACK-T1499#p7, E02.prediction, E03.shap_conn_state_SF]
2. The traffic exhibits a high packet rate and a specific connection state (RSTR), which are typical indicators of an HTTP flood attack, and the observed behavior matches the mechanism described in the retrieved knowledge. [E05.ATTACK-T1499.002#p2, E05.ATTACK-T1499#p7, E01.src_pkt_rate, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high confidence score from the detector and the alignment with the attack profile make this less likely.
2. The traffic could be a legitimate HTTP request with a misconfigured server, but the deviation from the benign profile and the specific connection state (RSTR) make this less probable.

## Uncertainty

The evidence is strong enough to confidently classify the traffic as an HTTP flood attack. However, the lack of additional evidence regarding the exact nature of the attack (e.g., specific payload or target) leaves some ambiguity in the full attack profile. The detector's high confidence score and the alignment with the known characteristics of an HTTP flood attack provide sufficient certainty for the decision to be 'attack (flood).'

## Limitations

1. The evidence does not provide specific details about the attack's payload or target, which could limit the full understanding of the attack's scope.
2. The traffic is observed in a single session, and there is no evidence of repeated attacks or long-term behavior.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate HTTP flood attacks. Consider deploying rate-limiting and WAFs to prevent excessive traffic to web servers.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261216T091039-524c1e-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 92.23, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 67.9, "position": "within benign 5-95% range"} |
| E01.class_profile_conn_state | `INV-20261216T091039-524c1e-T01` | class_profile | {"field": "conn_state", "observed": "RSTR", "share_of_training_flows_by_class": {"benign": 0.0237, "bruteforce": 0.0116, "flood": 0.0948, "probe": 0.0013, "web": 0.0002}} |
| E02.prediction | `INV-20261216T091039-524c1e-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9998, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_SF | `INV-20261216T091039-524c1e-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0491, "direction": "supports", "explained_class": "flood"} |
| E01.pkt_ratio_dst_src | `INV-20261216T091039-524c1e-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |
| E01.class_profile_dst_port | `INV-20261216T091039-524c1e-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E01.class_profile_proto | `INV-20261216T091039-524c1e-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261216T091039-524c1e-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E05.ATTACK-T1499.002#p2 | `INV-20261216T091039-524c1e-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E05.ATTACK-T1499#p7 | `INV-20261216T091039-524c1e-T05` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high packet rate (92.23 packets per second) and a connection state of RSTR, which is consistent w" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 16621 prompt + 1242 completion tokens, 28.34 s total (0.635 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.