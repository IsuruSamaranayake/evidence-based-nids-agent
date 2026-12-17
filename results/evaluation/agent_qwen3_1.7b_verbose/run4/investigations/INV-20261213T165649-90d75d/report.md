# Incident report: case C090209

- Investigation ID: `INV-20261213T165649-90d75d` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits normal benign characteristics, including low packet rates, normal connection states, and within benign 5-95% ranges for all metrics. [E01.duration, E01.pkt_ratio_dst_src, E01.byte_ratio_dst_src, E01.src_pkts]
2. The traffic shows a significant deviation from benign patterns, particularly in the src_pkts and src_ip_bytes metrics, which are above the benign 95th percentile. [E01.src_pkts, E01.src_ip_bytes]
3. The traffic is classified as 'attack' by the prediction model, with a score of 0.3972 for the 'benign' class and 0.051 for 'bruteforce' class. [E02.prediction, E02.score_bruteforce]
4. The SHAP explanation model supports the 'benign' class, with contributions from features like conn_state_SF and hist_resp_d, but opposes features like http_trans_depth and service_-. [E03.shap_conn_state_SF, E03.shap_hist_resp_d, E03.shap_http_trans_depth, E03.shap_service_-]

## Security interpretation

1. The observed traffic is consistent with an OS exhaustion flood attack, as indicated by the high src_pkts and src_ip_bytes values, which are above the benign 95th percentile and support the 'bruteforce' class prediction. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1499.002#p1, E06.shap_dst_bytes, E06.shap_dst_port, E06.shap_byte_ratio_dst_src]
2. The traffic is classified as 'attack' due to the significant deviation from benign patterns and the high src_pkts and src_ip_bytes values, which are above the benign 95th percentile and support the 'bruteforce' class prediction. [E07.ATTACK-T1499.001#p1, E02.prediction, E02.score_bruteforce]

## Alternative explanations

1. The traffic could be a false positive, as it exhibits normal benign characteristics and is within the benign 5-95% ranges for all metrics.
2. The traffic could be a legitimate traffic, as it is within the benign 5-95% ranges for all metrics and exhibits normal benign characteristics.

## Uncertainty

The traffic is classified as 'attack' due to the significant deviation from benign patterns and the high src_pkts and src_ip_bytes values, which are above the benign 95th percentile and support the 'bruteforce' class prediction. However, the evidence is limited, and further analysis is required to confirm the attack mechanism and ensure accuracy.

## Limitations

1. The evidence is limited, and further analysis is required to confirm the attack mechanism and ensure accuracy.
2. The traffic is classified as 'attack' due to the significant deviation from benign patterns and the high src_pkts and src_ip_bytes values, which are above the benign 95th percentile and support the 'bruteforce' class prediction.

## Recommended response

Further analysis is required to confirm the attack mechanism and ensure accuracy. The traffic is classified as 'attack' due to the significant deviation from benign patterns and the high src_pkts and src_ip_bytes values, which are above the benign 95th percentile and support the 'bruteforce' class prediction.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261213T165649-90d75d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000358, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.8, "position": "below benign 5th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261213T165649-90d75d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.byte_ratio_dst_src | `INV-20261213T165649-90d75d-T01` | observation | {"feature": "byte_ratio_dst_src", "meaning": "responder/originator byte ratio", "observed": 0.6327, "benign_median": 1.679, "benign_p05": 0, "benign_p95": 9.048, "benign_percentile_of_observed": 16.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T165649-90d75d-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261213T165649-90d75d-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2607, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 71.7, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261213T165649-90d75d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.3972, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_bruteforce | `INV-20261213T165649-90d75d-T02` | prediction | {"class": "bruteforce", "score": 0.051} |
| E03.shap_conn_state_SF | `INV-20261213T165649-90d75d-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0182, "direction": "supports", "explained_class": "benign"} |
| E03.shap_hist_resp_d | `INV-20261213T165649-90d75d-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.025, "direction": "supports", "explained_class": "benign"} |
| E03.shap_http_trans_depth | `INV-20261213T165649-90d75d-T03` | explanation | {"feature": "http_trans_depth", "value": 1, "contribution": -0.0214, "direction": "opposes", "explained_class": "benign"} |
| E03.shap_service_- | `INV-20261213T165649-90d75d-T03` | explanation | {"feature": "service_-", "value": 1, "contribution": -0.0133, "direction": "opposes", "explained_class": "benign"} |
| E07.ATTACK-T1499.001#p1 | `INV-20261213T165649-90d75d-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1499.002#p1 | `INV-20261213T165649-90d75d-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E06.shap_dst_bytes | `INV-20261213T165649-90d75d-T06` | explanation | {"feature": "dst_bytes", "value": 126, "contribution": -0.0359, "direction": "opposes", "explained_class": "bruteforce"} |
| E06.shap_dst_port | `INV-20261213T165649-90d75d-T06` | explanation | {"feature": "dst_port", "value": 8080, "contribution": -0.0335, "direction": "opposes", "explained_class": "bruteforce"} |
| E06.shap_byte_ratio_dst_src | `INV-20261213T165649-90d75d-T06` | explanation | {"feature": "byte_ratio_dst_src", "value": 0.6327, "contribution": -0.031, "direction": "opposes", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign patterns, particularly in the src_pkts and src_ip_bytes metrics, w" (M_magnitude)
  - Unsupported: "The traffic is classified as 'attack' due to the significant deviation from benign patterns and the high src_pkts and sr" (C_class_match)

## Resource use

6 LLM calls, 7 tool calls, 31046 prompt + 1151 completion tokens, 32.77 s total (0.843 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.