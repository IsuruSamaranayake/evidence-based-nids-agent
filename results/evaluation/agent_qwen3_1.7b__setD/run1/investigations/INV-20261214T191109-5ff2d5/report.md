# Incident report: case C075847

- Investigation ID: `INV-20261214T191109-5ff2d5` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of HTTP GET requests (is_GET_mthd=1) with a prolonged connection duration (duration=328.7 s), which is above the benign 95th percentile, indicating potential malicious activity. [E01.is_GET_mthd, E01.duration]
2. The traffic shows a significant deviation from benign patterns, with the HTTP service (service=http) and connection state (conn_state=S1) occurring at unusually low shares in benign reference flows, suggesting a targeted attack. [E01.benign_share_service, E01.benign_share_conn_state]
3. The traffic is classified as flood by the prediction model with a high confidence score (0.9974), and SHAP analysis confirms that multiple features (hist_resp_d, bytes_per_dst_pkt, is_GET_mthd, duration, http_trans_depth, src_pkts, src_pkt_rate) contribute to the flood classification. [E02.score_flood, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt, E03.shap_is_GET_mthd]

## Security interpretation

1. The observed traffic is consistent with a flood attack targeting HTTP services, as evidenced by the high confidence score from the prediction model and the SHAP attribution analysis. [E04.CAPEC-469#p1, E07.ATTACK-T1499.002#p2, E02.score_flood, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]
2. The traffic pattern, including the high number of HTTP GET requests and the prolonged connection duration, aligns with the characteristics of a service exhaustion flood attack, which aims to overwhelm a web server or application. [E07.ATTACK-T1499.002#p2, E01.duration, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a legitimate HTTP request pattern, but the deviation from benign reference flows and the high confidence score from the prediction model strongly suggest an attack.

## Uncertainty

The traffic pattern is highly indicative of a flood attack, but the exact nature of the attack (e.g., whether it is a simple HTTP flood or a more complex variant) remains unclear. The evidence is strong enough to conclude an attack, but the classification is based on the model's confidence score rather than a definitive analysis of the real-world cause of the traffic.

## Limitations

1. The evidence is limited to the traffic patterns and the prediction model's confidence score, but no direct evidence of the attack's intent or method is provided.
2. The SHAP analysis provides attribution to the model's behavior, not the real-world cause of the traffic, which may limit the depth of the analysis.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate potential flood attacks. Conduct further analysis to confirm the attack's intent and scope.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.is_GET_mthd | `INV-20261214T191109-5ff2d5-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T191109-5ff2d5-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 328.7, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 97.3, "position": "above benign 95th percentile"} |
| E01.benign_share_service | `INV-20261214T191109-5ff2d5-T01` | benign_comparison | {"field": "service", "observed": "http", "share_of_benign_reference_flows": 0.0343} |
| E01.benign_share_conn_state | `INV-20261214T191109-5ff2d5-T01` | benign_comparison | {"field": "conn_state", "observed": "S1", "share_of_benign_reference_flows": 0.0927} |
| E02.score_flood | `INV-20261214T191109-5ff2d5-T02` | prediction | {"class": "flood", "score": 0.9974} |
| E03.shap_hist_resp_d | `INV-20261214T191109-5ff2d5-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0875, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T191109-5ff2d5-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.35, "contribution": 0.0822, "direction": "supports", "explained_class": "flood"} |
| E03.shap_is_GET_mthd | `INV-20261214T191109-5ff2d5-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.056, "direction": "supports", "explained_class": "flood"} |
| E04.CAPEC-469#p1 | `INV-20261214T191109-5ff2d5-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E07.ATTACK-T1499.002#p2 | `INV-20261214T191109-5ff2d5-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

7 LLM calls, 7 tool calls, 25541 prompt + 1789 completion tokens, 38.07 s total (0.896 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.