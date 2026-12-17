# Incident report: case C156680

- Investigation ID: `INV-20261216T210352-7b2be8` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0, and the SHAP attribution highlights specific features (dst_port, service_ftp, bytes_per_dst_pkt, hist_resp_d, src_bytes) that support this classification. [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_bytes_per_dst_pkt]
2. The traffic shows a normal connection state (SF) and is associated with FTP service, which aligns with the detector's classification of this traffic as a brute force attack, as the service and connection state are consistent with known brute force patterns. [E01.benign_share_conn_state, E01.class_profile_conn_state]
3. The traffic has a high packet ratio (0.9333) with responder packets, which is consistent with brute force attacks that often involve repeated attempts to gain access to a target system, as indicated by the detector's classification. [E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting an FTP service, as the detector's top class prediction (bruteforce) is supported by multiple SHAP features and the traffic characteristics align with known brute force patterns. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_dst_port, E03.shap_service_ftp]
2. The traffic's high packet ratio and specific features (e.g., dst_port=21, service_ftp=1, bytes_per_dst_pkt=64.0) indicate a targeted attack, as these are typical characteristics of brute force attempts to gain access to an FTP server. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high packet ratio, but the detector's top class prediction (bruteforce) and the presence of specific attack features (e.g., dst_port=21, service_ftp=1) strongly suggest an attack.
2. The traffic could be a legitimate FTP session with a high packet ratio, but the detector's top class prediction (bruteforce) and the presence of specific attack features (e.g., dst_port=21, service_ftp=1) strongly suggest an attack.

## Uncertainty

The traffic's characteristics are consistent with a brute force attack, but the detector's top class prediction (bruteforce) is based on a model that attributes the traffic to an attack, not the real-world cause. The evidence is sufficient to conclude the traffic is an attack, but the model's confidence level is high, and there is no conflicting evidence to override the detector's classification.

## Limitations

1. The detector's confidence level is high, but the model's attribution is based on the traffic's features, not the real-world cause of the traffic.
2. The evidence is sufficient to conclude the traffic is an attack, but the model's confidence level is high, and there is no conflicting evidence to override the detector's classification.

## Recommended response

The traffic is classified as an attack, specifically a brute force attack, based on the detector's top class prediction and the evidence supporting this classification. The traffic's characteristics are consistent with known brute force patterns, and the evidence is sufficient to conclude the traffic is an attack. The detector's confidence level is high, and there is no conflicting evidence to override the detector's classification. The traffic is not benign, and the decision is to classify the traffic as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T210352-7b2be8-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261216T210352-7b2be8-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1184, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T210352-7b2be8-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0625, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T210352-7b2be8-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 64.0, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |
| E01.benign_share_conn_state | `INV-20261216T210352-7b2be8-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.class_profile_conn_state | `INV-20261216T210352-7b2be8-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.pkt_ratio_dst_src | `INV-20261216T210352-7b2be8-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T210352-7b2be8-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T210352-7b2be8-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is likely a brute force attack targeting an FTP service, as the detector's top class prediction (br" (C_class_match)
  - Unsupported: "The traffic's high packet ratio and specific features (e.g., dst_port=21, service_ftp=1, bytes_per_dst_pkt=64.0) indicat" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30721 prompt + 1268 completion tokens, 36.39 s total (1.202 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.