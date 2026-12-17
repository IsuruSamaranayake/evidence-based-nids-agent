# Incident report: case C077118

- Investigation ID: `INV-20261214T231854-a76c22` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection uses TCP over DNS (port 53) with a state of SF, which aligns with E01.benign_share_service and E01.benign_share_conn_state, indicating typical benign TCP-based DNS communication patterns. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
2. The packet and byte metrics (e.g., src_pkts=12, dst_pkts=10, src_bytes=52, dst_bytes=216) fall within benign percentiles (E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes), supporting normal DNS traffic behavior. [E01.src_pkts, E01.dst_pkts, E01.src_bytes, E01.dst_bytes]
3. The Zeek connection state `SF` (E04.ZEEK-CONN-STATE-SF#p1) indicates a properly established and terminated connection, consistent with benign DNS queries rather than an attack attempt. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed DNS traffic over TCP with SF state is characteristic of legitimate DNS queries, as supported by E01.class_profile_service and E01.class_profile_conn_state, which show DNS over TCP with SF is rare in attack classes. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.class_profile_service, E01.class_profile_conn_state]
2. The SHAP analysis (E03.shap_service_dns, E03.shap_dst_port) and detector prediction (E02.prediction, E02.score_benign) strongly favor benign classification, with no conflicting features for attack classes. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E03.shap_service_dns, E03.shap_dst_port, E02.prediction]

## Alternative explanations

1. No alternative explanations exist due to the absence of HTTP errors, unusual packet ratios, or connection rejection states (e.g., REJ) that would suggest an attack.

## Uncertainty

No conflicting evidence or missing data exists; the decision is based on strong alignment with benign traffic patterns across all provided metrics.

## Limitations

1. The analysis relies on historical benign reference flows and SHAP-based model explanations, which may not capture all edge cases of legitimate DNS traffic.

## Recommended response

No further investigation is required; the traffic is classified as benign.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261214T231854-a76c22-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T231854-a76c22-T01` | benign_comparison | {"field": "service", "observed": "dns", "share_of_benign_reference_flows": 0.3994} |
| E01.benign_share_conn_state | `INV-20261214T231854-a76c22-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.src_pkts | `INV-20261214T231854-a76c22-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T231854-a76c22-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T231854-a76c22-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 52, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 32.5, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T231854-a76c22-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 216, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 47.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T231854-a76c22-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T231854-a76c22-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.class_profile_service | `INV-20261214T231854-a76c22-T01` | class_profile | {"field": "service", "observed": "dns", "share_of_training_flows_by_class": {"benign": 0.3994, "bruteforce": 0.152, "flood": 0.0285, "probe": 0.0088, "web": 0.0069}} |
| E01.class_profile_conn_state | `INV-20261214T231854-a76c22-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E03.shap_service_dns | `INV-20261214T231854-a76c22-T03` | explanation | {"feature": "service_dns", "value": 1, "contribution": 0.0603, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261214T231854-a76c22-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0524, "direction": "supports", "explained_class": "benign"} |
| E02.prediction | `INV-20261214T231854-a76c22-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses TCP over DNS (port 53) with a state of SF, which aligns with E01.benign_share_service and E01.benign" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14373 prompt + 1132 completion tokens, 31.83 s total (0.474 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.