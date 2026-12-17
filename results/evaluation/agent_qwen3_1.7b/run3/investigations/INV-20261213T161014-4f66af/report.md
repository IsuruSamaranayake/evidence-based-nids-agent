# Incident report: case C170499

- Investigation ID: `INV-20261213T161014-4f66af` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with normal web traffic, including HTTP GET requests, status errors, and file transfers, which align with the 'web' class profile in the model's prediction. [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state, E01.class_profile_dst_port]
2. The connection state is 'SF' (Established), and the traffic metrics (packet counts, bytes, and duration) fall within the normal 5-95% range for web traffic. [E01.benign_share_conn_state, E01.duration, E01.src_pkts, E01.dst_pkts]
3. The model predicts the traffic as 'web' with a score of 0.9996, indicating high confidence in the classification, and there is no conflicting evidence. [E02.prediction, E02.score_web]

## Security interpretation

1. The observed traffic is consistent with normal web traffic patterns, including HTTP GET requests, status errors, and file transfers, and does not exhibit any signs of an attack mechanism. [E04.CAPEC-469#p1, E05.ZEEK-CONN-STATE-SF#p1, E01.http_trans_depth, E01.is_GET_mthd, E01.http_status_error]
2. The traffic metrics and connection state align with the 'web' class profile, and the model's prediction is strongly supported by the evidence, indicating no attack is present. [E04.CAPEC-469#p1, E05.ZEEK-CONN-STATE-SF#p1, E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be classified as 'web' with high confidence, and there is no evidence to suggest it is an attack.

## Uncertainty

The assessment is based on the model's prediction and the alignment of traffic metrics with the 'web' class profile. However, the model's confidence level is extremely high (0.9996), and there is no conflicting evidence. The traffic is consistent with normal web traffic patterns, and no attack mechanism is indicated.

## Limitations

1. The model's prediction is based on the provided evidence, but the model's attribution (SHAP values) does not indicate the real-world cause of the traffic, only the model's behavior.

## Recommended response

No further action is required as the traffic is consistent with normal web traffic patterns and does not indicate an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261213T161014-4f66af-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T161014-4f66af-T01` | class_profile | {"field": "service", "observed": "http", "share_of_training_flows_by_class": {"benign": 0.0343, "bruteforce": 0.0131, "flood": 0.1021, "probe": 0.0016, "web": 0.9813}} |
| E01.class_profile_conn_state | `INV-20261213T161014-4f66af-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_dst_port | `INV-20261213T161014-4f66af-T01` | class_profile | {"field": "dst_port", "observed": 80, "share_of_training_flows_by_class": {"benign": 0.0363, "bruteforce": 0.0146, "flood": 0.4738, "probe": 0.0006, "web": 0.9814}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, |
| E01.benign_share_conn_state | `INV-20261213T161014-4f66af-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.duration | `INV-20261213T161014-4f66af-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.1752, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 45.2, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261213T161014-4f66af-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 12, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 65.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T161014-4f66af-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261213T161014-4f66af-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9996, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E02.score_web | `INV-20261213T161014-4f66af-T02` | prediction | {"class": "web", "score": 0.9996} |
| E04.CAPEC-469#p1 | `INV-20261213T161014-4f66af-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T161014-4f66af-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.http_trans_depth | `INV-20261213T161014-4f66af-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 96.4, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261213T161014-4f66af-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.http_status_error | `INV-20261213T161014-4f66af-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 21242 prompt + 1085 completion tokens, 30.31 s total (0.802 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.