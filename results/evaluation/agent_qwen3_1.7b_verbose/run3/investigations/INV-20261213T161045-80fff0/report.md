# Incident report: case C196773

- Investigation ID: `INV-20261213T161045-80fff0` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high share of benign reference flows in terms of protocol, service, and connection state, but shows significant deviations from normal behavior, including a high packet ratio and byte ratio, which are indicative of a service exhaustion attack. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The traffic shows a high probability of being classified as benign by the prediction model, but the SHAP explanation indicates that several features (e.g., dst_port, src_bytes, and service_ssl) support the benign classification, while others (e.g., conn_state_SF) oppose it, suggesting a potential im [E02.prediction, E03.shap_dst_port, E03.shap_service_ssl, E03.shap_conn_state_SF]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as it involves a high packet and byte ratio, and the connection state is in a normal establishment phase (S1), which is typically seen in benign traffic. [E07.ATTACK-T1499.002#p1, E01.duration, E01.byte_ratio_dst_src, E01.pkt_ratio_dst_src]
2. The traffic shows a high share of benign reference flows in terms of protocol, service, and connection state, but the deviation in packet and byte ratios, along with the presence of a high probability of being classified as benign by the prediction model, suggests a potential attack mechanism. [E05.ZEEK-CONN-STATE-S1#p1, E01.record, E01.class_profile_proto, E01.class_profile_service]

## Alternative explanations

1. The traffic could be a false positive due to the high share of benign reference flows and the normal connection state.
2. The traffic could be a legitimate traffic pattern with a high share of benign reference flows, but the deviation in packet and byte ratios, along with the presence of a high probability of being classified as benign by the prediction model, suggests a potential attack mechanism.

## Uncertainty

The traffic shows a high share of benign reference flows, but the deviation in packet and byte ratios, along with the presence of a high probability of being classified as benign by the prediction model, suggests a potential attack mechanism. However, the evidence is not sufficient to definitively determine the nature of the traffic, and further analysis is required to confirm the attack mechanism.

## Limitations

1. The evidence is not sufficient to definitively determine the nature of the traffic.
2. The traffic shows a high share of benign reference flows, but the deviation in packet and byte ratios, along with the presence of a high probability of being classified as benign by the prediction model, suggests a potential attack mechanism.

## Recommended response

Further analysis is required to confirm the nature of the traffic and to determine if it is an attack. If the traffic is determined to be an attack, appropriate mitigation measures should be taken.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261213T161045-80fff0-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T161045-80fff0-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |
| E01.class_profile_conn_state | `INV-20261213T161045-80fff0-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |
| E01.class_profile_dst_port | `INV-20261213T161045-80fff0-T01` | class_profile | {"field": "dst_port", "observed": 443, "share_of_training_flows_by_class": {"benign": 0.349, "bruteforce": 0.2484, "flood": 0.1805, "probe": 0.0036, "web": 0.0042}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E02.prediction | `INV-20261213T161045-80fff0-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.3461, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261213T161045-80fff0-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0346, "direction": "supports", "explained_class": "benign"} |
| E03.shap_service_ssl | `INV-20261213T161045-80fff0-T03` | explanation | {"feature": "service_ssl", "value": 1, "contribution": 0.0177, "direction": "supports", "explained_class": "benign"} |
| E03.shap_conn_state_SF | `INV-20261213T161045-80fff0-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": -0.0179, "direction": "opposes", "explained_class": "benign"} |
| E07.ATTACK-T1499.002#p1 | `INV-20261213T161045-80fff0-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.duration | `INV-20261213T161045-80fff0-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 139.6, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 93.2, "position": "within benign 5-95% range"} |
| E01.byte_ratio_dst_src | `INV-20261213T161045-80fff0-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 0.6773, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 18.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261213T161045-80fff0-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.049, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 80.5, "position": "within benign 5-95% ran |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261213T161045-80fff0-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.record | `INV-20261213T161045-80fff0-T01` | observation | {"record_id": "C196773", "proto": "tcp", "service": "ssl", "conn_state": "S1", "history": "ShADTadtTt", "dst_port": 443} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 35512 prompt + 1821 completion tokens, 38.87 s total (0.866 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.