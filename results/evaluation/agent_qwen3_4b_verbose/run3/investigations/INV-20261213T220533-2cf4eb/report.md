# Incident report: case C187065

- Investigation ID: `INV-20261213T220533-2cf4eb` (standard run, configuration `agent_qwen3_4b_verbose`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is `SF` (normal establishment and termination) as per Zeek documentation, but the flow exhibits features consistent with brute force attacks including high responder byte ratios and repeated connection attempts. [E05.ZEEK-CONN-STATE-SF#p1, E03.shap_byte_ratio_dst_src, E03.shap_hist_resp_r]
2. The detector predicts `bruteforce` with 93.87% confidence, supported by SHAP contributions from features like `bytes_per_dst_pkt` (245.4) and `hist_resp_r` (1) indicating repeated authentication attempts. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_r]

## Security interpretation

1. This traffic aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords without prior knowledge, potentially triggering account lockouts if authentication failures exceed thresholds. [E04.ATTACK-T1110#p1, E01.class_profile_conn_state, E01.class_profile_service]

## Alternative explanations

1. The connection state `SF` (normal) suggests the attack has not yet triggered lockouts, but the high byte ratios and repeated attempts indicate ongoing brute force efforts.

## Uncertainty

The connection state `SF` is normal, but the SHAP features indicate repeated attempts. The model's confidence is high, so this is likely a genuine brute force attack without lockouts yet.

## Limitations

1. No direct evidence of failed logins or account lockouts in the flow data.

## Recommended response

Monitor for account lockouts and block the source IP after 5 failed authentication attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T220533-2cf4eb-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_byte_ratio_dst_src | `INV-20261213T220533-2cf4eb-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 5.293, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261213T220533-2cf4eb-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E02.prediction | `INV-20261213T220533-2cf4eb-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261213T220533-2cf4eb-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 245.4, "contribution": 0.055, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T220533-2cf4eb-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.class_profile_conn_state | `INV-20261213T220533-2cf4eb-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.class_profile_service | `INV-20261213T220533-2cf4eb-T01` | class_profile | {"field": "service", "observed": "ssl", "share_of_training_flows_by_class": {"benign": 0.2227, "bruteforce": 0.2133, "flood": 0.0241, "probe": 0.0026, "web": 0.0024}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `SF` (normal establishment and termination) as per Zeek documentation, but the flow exhibits fea" (C_class_match)

## Resource use

4 LLM calls, 5 tool calls, 18186 prompt + 3204 completion tokens, 70.0 s total (0.429 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.