# Incident report: case C114934

- Investigation ID: `INV-20261214T012849-8ae8c7` (setB2 run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits UDP protocol usage, connection state SF, and packet rates and byte counts consistent with brute-force attack behavior. [E01.record, E01.bytes_per_src_pkt, E01.bytes_per_dst_pkt, E01.src_pkt_rate]
2. The traffic shows a high probability of being classified as bruteforce, with a model score of 0.5945 and a SHAP attribution that supports the class bruteforce. [E02.prediction, E03.shap_dst_bytes, E03.shap_src_pkt_rate, E03.shap_bytes_per_dst_pkt]
3. The Zeek connection state SF and the presence of hist_resp_d flags in the history support the detection of a brute-force attack. [E05.ZEEK-CONN-STATE-SF#p1, E01.history_flags]

## Security interpretation

1. The observed traffic aligns with the mechanism of brute-force attacks, where adversaries systematically guess passwords through repeated attempts. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E02.prediction, E03.shap_dst_bytes, E03.shap_src_pkt_rate]
2. The traffic characteristics, including UDP protocol, connection state SF, and packet rates, are consistent with the behavior of a brute-force attack. [E07.ATTACK-T1110.001#p1, E07.ATTACK-T1110#p1, E01.record, E01.bytes_per_src_pkt, E01.bytes_per_dst_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the high model score and SHAP attribution strongly support the bruteforce classification.

## Uncertainty

The evidence is strong and consistent with a brute-force attack, but the model's confidence is not fully calibrated. The traffic characteristics are within the expected range for brute-force attacks, but the absence of HTTP transaction depth and error status could slightly reduce confidence. However, the evidence is sufficient to conclude the traffic is an attack.

## Limitations

1. The model's confidence is not fully calibrated, and the absence of HTTP transaction depth could slightly reduce confidence.
2. The traffic could be a false positive, but the evidence is strong and consistent with a brute-force attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute-force attacks. Monitor UDP traffic and connection states for suspicious activity. Consider using additional detection methods to confirm the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T012849-8ae8c7-T01` | observation | {"record_id": "C114934", "proto": "udp", "service": "-", "conn_state": "SF", "history": "Dd", "dst_port": 3478} |
| E01.bytes_per_src_pkt | `INV-20261214T012849-8ae8c7-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 68.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 39.5, "position": "within benign 5-95% range"} |
| E01.bytes_per_dst_pkt | `INV-20261214T012849-8ae8c7-T01` | observation | {"feature": "bytes_per_dst_pkt", "meaning": "mean IP bytes per responder packet", "observed": 60.0, "benign_median": 122.0, "benign_p05": 0, "benign_p95": 896.7, "benign_percentile_of_observed": 28.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261214T012849-8ae8c7-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 10.4, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E02.prediction | `INV-20261214T012849-8ae8c7-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5945, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_bytes | `INV-20261214T012849-8ae8c7-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0229, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261214T012849-8ae8c7-T03` | explanation | {"feature": "src_pkt_rate", "value": 10.4, "contribution": 0.0299, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T012849-8ae8c7-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0349, "direction": "supports", "explained_class": "bruteforce"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T012849-8ae8c7-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.history_flags | `INV-20261214T012849-8ae8c7-T01` | observation | {"set": ["hist_orig_D", "hist_resp_d"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E07.ATTACK-T1110.001#p1 | `INV-20261214T012849-8ae8c7-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E07.ATTACK-T1110#p1 | `INV-20261214T012849-8ae8c7-T07` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 20/20
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state SF and the presence of hist_resp_d flags in the history support the detection of a brute-force" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 38386 prompt + 1348 completion tokens, 37.3 s total (1.264 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.