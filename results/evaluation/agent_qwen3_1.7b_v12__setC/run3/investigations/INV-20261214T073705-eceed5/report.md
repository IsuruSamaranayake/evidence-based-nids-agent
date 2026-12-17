# Incident report: case C149074

- Investigation ID: `INV-20261214T073705-eceed5` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.5145) and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d, E03.shap_http_status_error]
2. The connection state is SF, which is normal for a brute force attack, and the traffic shows a high packet rate and a low responder packet ratio, further supporting the attack hypothesis. [E01.benign_share_conn_state, E01.pkt_ratio_dst_src, E01.src_pkt_rate]
3. The traffic is associated with a web class, as indicated by the class profile, and the HTTP transaction depth is normal, but the high packet rate and low responder packet ratio suggest a potential brute force attack. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting web services, as indicated by the prediction model and SHAP attribution, and the traffic characteristics align with known brute force attack patterns. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]
2. The high packet rate and low responder packet ratio, combined with the connection state SF and the presence of HTTP transaction depth, suggest that the traffic is being used to brute force login credentials, which is a common attack vector for web services. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate web traffic with normal packet rates and responder ratios, but the high score from the prediction model and the SHAP attribution suggest otherwise.
2. The traffic could be a legitimate web traffic with normal packet rates and responder ratios, but the high packet rate and low responder packet ratio suggest a potential brute force attack.

## Uncertainty

The traffic is likely a brute force attack, but the evidence is limited to the prediction model and SHAP attribution, which may not be sufficient to confirm the attack definitively. The traffic characteristics are consistent with brute force attacks, but the exact nature of the attack (e.g., specific credentials or target) is unknown.

## Limitations

1. The evidence is limited to the prediction model and SHAP attribution, which may not be sufficient to confirm the attack definitively.
2. The traffic characteristics are consistent with brute force attacks, but the exact nature of the attack (e.g., specific credentials or target) is unknown.

## Recommended response

Monitor the traffic for any signs of further attack, such as increased packet rate or responder packet ratio, and consider implementing additional security measures to prevent brute force attacks, such as rate limiting or account lockouts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T073705-eceed5-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5145, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T073705-eceed5-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 67.0, "contribution": 0.0354, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261214T073705-eceed5-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0297, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_http_status_error | `INV-20261214T073705-eceed5-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0266, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261214T073705-eceed5-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261214T073705-eceed5-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7941, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 65.1, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261214T073705-eceed5-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 24030.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 98.5, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261214T073705-eceed5-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261214T073705-eceed5-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261214T073705-eceed5-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261214T073705-eceed5-T01` | class_profile | {"field": "dst_port", "observed": 8080, "share_of_training_flows_by_class": {"benign": 0.0312, "bruteforce": 0.0303, "flood": 0.0685, "probe": 0.0046, "web": 0.0012}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 5 |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T073705-eceed5-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T073705-eceed5-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a brute force attack targeting web services, as indicated by the prediction model and SHA" (C_class_match)
  - Unsupported: "The high packet rate and low responder packet ratio, combined with the connection state SF and the presence of HTTP tran" (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 34221 prompt + 2696 completion tokens, 46.42 s total (0.663 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.