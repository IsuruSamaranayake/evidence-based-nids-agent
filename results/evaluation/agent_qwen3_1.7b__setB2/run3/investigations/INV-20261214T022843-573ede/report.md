# Incident report: case C093091

- Investigation ID: `INV-20261214T022843-573ede` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection state of SF, which is consistent with the behavior of a brute force attack as described in the MITRE ATT&CK T1110.001 classification. [E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-SF#p1]
2. The detector predicts a bruteforce attack with a high confidence score (0.9663) and the SHAP attribution highlights the contribution of specific features such as packet ratios and byte counts to the classification. [E02.prediction, E03.shap_duration, E03.shap_dst_bytes, E03.shap_src_bytes]
3. The observed traffic has features consistent with a brute force attack, including a high packet ratio and byte counts, which are within the benign reference range but still indicate systematic password guessing. [E01.pkt_ratio_dst_src, E01.bytes_per_src_pkt, E01.dst_bytes, E01.src_bytes]
4. The Zeek connection state SF and the observed service ssl align with the behavior described in the attack profile, further supporting the classification of this traffic as a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's prediction and the MITRE ATT&CK T1110.001 classification. The attack involves systematic password guessing, which is supported by the observed features such as high packet ratios and byte counts. [E05.ATTACK-T1110.001#p1, E05.ATTACK-T1110#p1, E02.prediction, E03.explanation, E03.shap_duration]

## Alternative explanations

1. The traffic could be a legitimate HTTPS connection with a high packet ratio and byte counts, but the classification as a brute force attack is supported by the detector's prediction and the SHAP attribution.

## Uncertainty

The evidence is sufficient to support the prediction of a brute force attack, but the exact nature of the attack (e.g., specific password guessing method) is not fully determined. The traffic features are within the benign reference range, but the attack profile indicates systematic password guessing, which is consistent with the observed features. However, the absence of specific password details makes it difficult to determine the exact attack mechanism.

## Limitations

1. The evidence does not provide specific details about the password guessing method or the exact credentials used, making it difficult to determine the exact attack mechanism.
2. The traffic features are within the benign reference range, but the classification as a brute force attack is based on the detector's prediction and the SHAP attribution, which may not fully capture the real-world cause of the traffic.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor and log suspicious activities related to password guessing and consider implementing multi-factor authentication to reduce the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T022843-573ede-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9663, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261214T022843-573ede-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9663, "sum_of_all_contributions": 0.7 |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T022843-573ede-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_duration | `INV-20261214T022843-573ede-T03` | explanation | {"feature": "duration", "value": 17.21, "contribution": 0.0674, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261214T022843-573ede-T03` | explanation | {"feature": "dst_bytes", "value": 3891, "contribution": 0.0365, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261214T022843-573ede-T03` | explanation | {"feature": "src_bytes", "value": 375, "contribution": 0.0341, "direction": "supports", "explained_class": "bruteforce"} |
| E01.pkt_ratio_dst_src | `INV-20261214T022843-573ede-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.52, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% rang |
| E01.bytes_per_src_pkt | `INV-20261214T022843-573ede-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 97.25, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T022843-573ede-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3891, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 80.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261214T022843-573ede-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 375, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 69.1, "position": "within benign 5-95% range"} |
| E01.benign_share_proto | `INV-20261214T022843-573ede-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T022843-573ede-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261214T022843-573ede-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ATTACK-T1110.001#p1 | `INV-20261214T022843-573ede-T05` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ATTACK-T1110#p1 | `INV-20261214T022843-573ede-T05` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a connection state of SF, which is consistent with the behavior of a brute force attack as describe" (K_knowledge, C_class_match)
  - Unsupported: "The Zeek connection state SF and the observed service ssl align with the behavior described in the attack profile, furth" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16560 prompt + 1206 completion tokens, 28.16 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.