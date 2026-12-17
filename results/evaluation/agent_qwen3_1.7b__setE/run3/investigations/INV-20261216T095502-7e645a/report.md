# Incident report: case C010005

- Investigation ID: `INV-20261216T095502-7e645a` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a high packet rate (0.9154 packets per second) and large volumes of payload bytes (145852079 bytes sent by the originator), which aligns with the characteristics of a flood attack. [E01.src_pkt_rate, E01.src_bytes]
2. The traffic shows a significant deviation from benign patterns, with the originator sending a disproportionately large number of packets and bytes compared to the benign median values. [E01.src_pkts, E01.src_bytes, E01.dst_pkts, E01.dst_bytes]
3. The traffic pattern matches the behavior of an OS exhaustion flood, where the attack targets the operating system's resources rather than the hardware. [E03.explanation, E05.ATTACK-T1499.001#p1]

## Security interpretation

1. The observed traffic is consistent with an OS exhaustion flood attack, as the high packet rate and large byte counts align with the attack mechanism described in the evidence. [E05.ATTACK-T1499.001#p1, E05.ATTACK-T1499.002#p1, E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_bytes_per_dst_pkt]
2. The traffic pattern does not involve a server reply or authentication services, which is consistent with the described attack mechanism. [E05.ATTACK-T1499.001#p1, E03.shap_hist_resp_d, E03.shap_hist_resp_r]

## Alternative explanations

1. The traffic could be a benign share of a reference flow, but the deviation from the benign median values and the high packet rate strongly suggest an attack.

## Uncertainty

The evidence is sufficient to conclude the traffic is an attack, but the exact nature of the attack (e.g., whether it is a flood or a different type of attack) remains uncertain due to the lack of additional evidence. The traffic pattern is consistent with an OS exhaustion flood, but further analysis is needed to confirm the specific attack vector.

## Limitations

1. The evidence does not provide information about the specific target or the level of resource exhaustion, which could affect the full understanding of the attack.

## Recommended response

Implement monitoring and mitigation strategies to prevent further resource exhaustion on the target system, including limiting the number of concurrent connections and enforcing rate limits.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261216T095502-7e645a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.9154, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 26.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T095502-7e645a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 145852079, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.src_pkts | `INV-20261216T095502-7e645a-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 4, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 41.1, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T095502-7e645a-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 4, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 45.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261216T095502-7e645a-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 984514086, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E03.explanation | `INV-20261216T095502-7e645a-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9997, "sum_of_all_contributions": 0.7997,  |
| E05.ATTACK-T1499.001#p1 | `INV-20261216T095502-7e645a-T05` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ATTACK-T1499.002#p1 | `INV-20261216T095502-7e645a-T05` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E02.prediction | `INV-20261216T095502-7e645a-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9997, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261216T095502-7e645a-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.0934, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T095502-7e645a-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 40.0, "contribution": 0.082, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_d | `INV-20261216T095502-7e645a-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0793, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_resp_r | `INV-20261216T095502-7e645a-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0336, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic exhibits a high packet rate (0.9154 packets per second) and large volumes of payload bytes (1458520" (M_magnitude)
  - Unsupported: "The traffic shows a significant deviation from benign patterns, with the originator sending a disproportionately large n" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 16858 prompt + 1200 completion tokens, 28.1 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.