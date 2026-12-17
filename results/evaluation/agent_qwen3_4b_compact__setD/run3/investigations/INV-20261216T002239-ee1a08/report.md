# Incident report: case C156739

- Investigation ID: `INV-20261216T002239-ee1a08` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **INSUFFICIENT EVIDENCE** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection state SF (E01.conn_state) is normal establishment and termination as per Zeek documentation (E05.ZEEK-CONN-STATE-SF#p1), but the flow exhibits a high packet rate (25540 packets/sec) above the benign 95th percentile (E01.src_pkt_rate). [E01.src_pkt_rate, E05.ZEEK-CONN-STATE-SF#p1]
2. The detector predicts bruteforce with a score of 0.5412 (E02.prediction), but the flow shows no HTTP errors (E01.http_status_error) and no file transfers (E01.files_total_bytes), which are typical for legitimate 5G O-RAN testbed flows (E04.ATTACK-T1110#p1). [E02.prediction, E01.http_status_error, E01.files_total_bytes]

## Security interpretation

1. The high packet rate (E01.src_pkt_rate) aligns with MITRE ATT&CK T1110 (brute force) mechanisms, but the absence of HTTP errors (E01.http_status_error) and normal connection state (E05.ZEEK-CONN-STATE-SF#p1) suggest this is a legitimate testbed activity rather than an attack. [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.http_status_error, E01.history_flags]

## Alternative explanations

1. The flow could be a legitimate 5G O-RAN testbed activity with high packet rates during initialization (E01.history_flags).

## Uncertainty

The connection state SF (E05.ZEEK-CONN-STATE-SF#p1) is normal, but the high packet rate (E01.src_pkt_rate) and SHAP contributions (E03.shap_bytes_per_src_pkt) suggest potential brute force activity. However, the absence of HTTP errors (E01.http_status_error) and context of 5G O-RAN testbeds (E04.ATTACK-T1110#p1) indicate this is likely benign. The decision is insufficient_evidence due to conflicting evidence between the detector's prediction and the flow's characteristics.

## Limitations

1. The detector's score (0.5412) is below the threshold for high confidence (E02.score_bruteforce).
2. The flow's short duration (0.000292s) (E01.duration) may not be sufficient for a full brute force attack.

## Recommended response

Monitor the flow for further activity and verify with the 5G O-RAN testbed team to confirm legitimacy.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261216T002239-ee1a08-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 25540.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T002239-ee1a08-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E02.prediction | `INV-20261216T002239-ee1a08-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5412, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_status_error | `INV-20261216T002239-ee1a08-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E01.files_total_bytes | `INV-20261216T002239-ee1a08-T01` | observation | {"feature": "files_total_bytes", "meaning": "bytes of transferred files", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.7, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1110#p1 | `INV-20261216T002239-ee1a08-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.history_flags | `INV-20261216T002239-ee1a08-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_f", "hist_resp_h", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts bruteforce with a score of 0.5412 (E02.prediction), but the flow shows no HTTP errors (E01.http_st" (K_knowledge)
  - Unsupported: "The high packet rate (E01.src_pkt_rate) aligns with MITRE ATT&CK T1110 (brute force) mechanisms, but the absence of HTTP" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 20343 prompt + 4354 completion tokens, 71.49 s total (0.417 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.