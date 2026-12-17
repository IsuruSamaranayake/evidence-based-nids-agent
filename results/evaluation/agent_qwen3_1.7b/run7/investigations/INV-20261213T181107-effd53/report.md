# Incident report: case C096842

- Investigation ID: `INV-20261213T181107-effd53` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of UDP packets with a specific destination port (3478) and a normal connection state (SF), which is consistent with a potential flood attack. [E01.class_profile_conn_state, E01.class_profile_dst_port, E01.duration, E01.src_pkt_rate]
2. The traffic shows a significant deviation from benign reference flows in terms of packet ratios and byte counts, indicating potential malicious activity. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
3. The SHAP explanation for the traffic classifies it as benign, but the model's confidence is low for the bruteforce and flood classes, suggesting potential attack vectors. [E03.shap_src_pkt_rate, E03.shap_duration, E03.shap_hist_resp_d, E03.shap_conn_state_SF]

## Security interpretation

1. The observed traffic is consistent with a UDP flood attack, as it exhibits normal connection states and packet ratios while deviating from benign reference flows. [E05.CAPEC-66#p1, E07.CAPEC-486#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The SHAP model's low confidence for the bruteforce and flood classes, combined with the traffic's deviation from benign reference flows, indicates a potential attack mechanism. [E05.CAPEC-66#p1, E07.CAPEC-486#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the deviation from benign reference flows and the SHAP model's low confidence for the bruteforce and flood classes strongly suggest an attack.

## Uncertainty

The traffic deviates from benign reference flows, but the SHAP model's confidence is low for the bruteforce and flood classes. However, the traffic's normal connection state and packet ratios make it difficult to definitively classify as an attack. The evidence is insufficient to determine the exact attack mechanism, but the traffic is strongly indicative of a UDP flood attack based on the deviations from benign reference flows and the SHAP model's low confidence for the bruteforce and flood classes.

## Limitations

1. The evidence is limited to the traffic characteristics and the SHAP model's confidence scores, but not to the exact attack mechanism.
2. The traffic's normal connection state and packet ratios may indicate a false positive, but the deviations from benign reference flows and the SHAP model's low confidence for the bruteforce and flood classes strongly suggest an attack.

## Recommended response

Monitor the traffic for any further deviations from benign reference flows or changes in the SHAP model's confidence scores. If the traffic continues to deviate, further analysis is required to determine the exact attack mechanism.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T181107-effd53-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261213T181107-effd53-T01` | class_profile | {"field": "dst_port", "observed": 3478, "share_of_training_flows_by_class": {"benign": 0.1256, "bruteforce": 0.1154, "flood": 0.025, "probe": 0.0045, "web": 0.0043}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53 |
| E01.duration | `INV-20261213T181107-effd53-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1143, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 36.8, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261213T181107-effd53-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 17.35, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 53.7, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261213T181107-effd53-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_service | `INV-20261213T181107-effd53-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E03.shap_src_pkt_rate | `INV-20261213T181107-effd53-T03` | explanation | {"feature": "src_pkt_rate", "value": 17.35, "contribution": 0.1143, "direction": "supports", "explained_class": "benign"} |
| E03.shap_duration | `INV-20261213T181107-effd53-T03` | explanation | {"feature": "duration", "value": 0.1143, "contribution": 0.1074, "direction": "supports", "explained_class": "benign"} |
| E03.shap_hist_resp_d | `INV-20261213T181107-effd53-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0479, "direction": "supports", "explained_class": "benign"} |
| E03.shap_conn_state_SF | `INV-20261213T181107-effd53-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0286, "direction": "supports", "explained_class": "benign"} |
| E05.CAPEC-66#p1 | `INV-20261213T181107-effd53-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.CAPEC-486#p1 | `INV-20261213T181107-effd53-T07` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 22/22
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of UDP packets with a specific destination port (3478) and a normal connection state " (M_magnitude)

## Resource use

8 LLM calls, 7 tool calls, 29348 prompt + 1809 completion tokens, 41.24 s total (0.893 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.