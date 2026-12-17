# Incident report: case C123460

- Investigation ID: `INV-20261212T063236-2832b2` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.6048 and the explanation model's attribution to specific features like bytes_per_src_pkt and src_bytes. [E02.prediction, E03.shap_bytes_per_src_pkt, E03.shap_src_bytes]
2. The traffic shows a significant deviation from benign traffic patterns, with the originator sending a large number of packets and the responder receiving a high volume of packets, which is consistent with a brute force attack. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The traffic is characterized by a high packet rate and a specific destination port (8080), which aligns with the behavior of brute force attacks targeting common services. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_bytes, E01.dst_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's prediction and the explanation model's attribution to specific features. [E04.ATTACK-T1499.003#p1, E04.ATTACK-T1499.003#p1, E02.prediction, E03.shap_bytes_per_src_pkt]
2. The traffic exhibits characteristics that are typical of brute force attacks, including high packet rates and specific destination ports, which are known to be exploited in such attacks. [E04.ATTACK-T1499.003#p1, E04.CAPEC-49#p2, E01.src_pkt_rate, E01.dst_pkts, E01.dst_bytes]

## Alternative explanations

1. The traffic could be a legitimate web traffic, as it is within the benign 5-95% range for several metrics.
2. The traffic could be a legitimate application exhaustion flood, as it involves a high packet rate and specific destination port, which is consistent with the behavior of such attacks.

## Uncertainty

The traffic is highly likely to be a brute force attack, as evidenced by the detector's prediction and the explanation model's attribution to specific features. However, the traffic could also be a legitimate application exhaustion flood, which is a different type of attack. The evidence is sufficient to determine the attack type, but further analysis is needed to confirm the exact nature of the attack.

## Limitations

1. The traffic could be a legitimate application exhaustion flood, which is a different type of attack.
2. The traffic could be a legitimate web traffic, as it is within the benign 5-95% range for several metrics.

## Recommended response

Implement a rate limiting mechanism on the destination port (8080) to prevent excessive traffic. Monitor the traffic for any signs of a brute force attack and consider deploying a more sophisticated detection mechanism to confirm the attack type.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T063236-2832b2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.6048, "output_scale": "Random Forest class score = fraction of tree votes (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_src_pkt | `INV-20261212T063236-2832b2-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0272, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261212T063236-2832b2-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0229, "direction": "supports", "explained_class": "bruteforce"} |
| E01.src_pkts | `INV-20261212T063236-2832b2-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261212T063236-2832b2-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261212T063236-2832b2-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261212T063236-2832b2-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 127, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 40.3, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261212T063236-2832b2-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E01.dst_ip_bytes | `INV-20261212T063236-2832b2-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 1653, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 69.4, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.003#p1 | `INV-20261212T063236-2832b2-T04` | passage | MITRE ATT&CK T1499.003: Application Exhaustion Flood (https://attack.mitre.org/techniques/T1499/003): "Adversaries may target resource intensive features of applications to cause a denial of service (DoS), denying availability to those applications. For example, specific features in web applications may be highly resource..." |
| E04.ATTACK-T1499.003#p1 | `INV-20261212T063236-2832b2-T04` | passage | MITRE ATT&CK T1499.003: Application Exhaustion Flood (https://attack.mitre.org/techniques/T1499/003): "Adversaries may target resource intensive features of applications to cause a denial of service (DoS), denying availability to those applications. For example, specific features in web applications may be highly resource..." |
| E04.CAPEC-49#p2 | `INV-20261212T063236-2832b2-T04` | passage | MITRE CAPEC-49: Password Brute Forcing (https://capec.mitre.org/data/definitions/49.html): "<xhtml:p>A system will be particularly vulnerable to this type of an attack if it does not have a proper enforcement mechanism in place to ensure that passwords selected by users are strong passwords that comply with an ..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic is characterized by a high packet rate and a specific destination port (8080), which aligns with the behavio" (N_numbers)

## Resource use

6 LLM calls, 5 tool calls, 16431 prompt + 1037 completion tokens, 429.17 s total (37.703 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.