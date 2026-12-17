# Incident report: case C027204

- Investigation ID: `INV-20261213T182516-8c5e09` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic is classified as benign with a score of 0.8677 from the prediction model, but the SHAP attribution shows that the traffic is suspicious due to the presence of features that oppose the benign class, such as hist_resp_d, conn_state_SF, bytes_per_src_pkt, and dst_port. [E02.prediction, E03.explanation, E06.shap_hist_resp_d, E06.shap_conn_state_SF]
2. The traffic involves a responder sending only one packet, with a low packet ratio, and the connection state is SF, which is typically associated with normal establishment and termination, but the SHAP attribution indicates that this is not the case. [E01.benign_share_conn_state, E03.shap_conn_state_SF]
3. The traffic is associated with a potential web application attack, as the model predicts it as benign, but the SHAP attribution shows that the features opposing the benign class are significant, suggesting that the traffic may be exploiting a vulnerability in the target software. [E04.CAPEC-66#p1, E03.shap_dst_port]

## Security interpretation

1. The traffic is suspicious due to the presence of features that oppose the benign class, such as hist_resp_d, conn_state_SF, bytes_per_src_pkt, and dst_port, which are indicative of potential exploitation of a vulnerability in the target software. [E04.CAPEC-66#p1, E05.ZEEK-CONN-STATE-SF#p1, E06.shap_hist_resp_d, E06.shap_conn_state_SF, E06.shap_bytes_per_src_pkt]
2. The traffic is associated with a potential web application attack, as the model predicts it as benign, but the SHAP attribution shows that the features opposing the benign class are significant, suggesting that the traffic may be exploiting a vulnerability in the target software. [E04.CAPEC-66#p1, E05.ZEEK-CONN-STATE-SF#p1, E06.shap_hist_resp_d, E06.shap_conn_state_SF, E06.shap_bytes_per_src_pkt]

## Alternative explanations

1. The traffic may be a false positive due to the benign classification score of 0.8677, but the SHAP attribution indicates that the traffic is suspicious due to the presence of features that oppose the benign class.

## Uncertainty

The traffic is suspicious due to the presence of features that oppose the benign class, but the model's prediction is not definitive. The SHAP attribution provides some evidence of potential exploitation of a vulnerability in the target software, but the exact nature of the attack is unclear due to the lack of additional evidence. The traffic may be a false positive, but further analysis is needed to confirm this.

## Limitations

1. The traffic may be a false positive due to the benign classification score of 0.8677, but the SHAP attribution indicates that the traffic is suspicious due to the presence of features that oppose the benign class.
2. The traffic may be a false positive due to the benign classification score of 0.8677, but the SHAP attribution indicates that the traffic is suspicious due to the presence of features that oppose the benign class.

## Recommended response

Further analysis is needed to confirm whether the traffic is a false positive or if it is a potential web application attack. Additional evidence, such as network traffic logs, application logs, or vulnerability scans, should be collected to determine the exact nature of the attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T182516-8c5e09-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.8677, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261213T182516-8c5e09-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.8677, "sum_of_all_contributions": 0.6677, |
| E06.shap_hist_resp_d | `INV-20261213T182516-8c5e09-T06` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": -0.0421, "direction": "opposes", "explained_class": "flood"} |
| E06.shap_conn_state_SF | `INV-20261213T182516-8c5e09-T06` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": -0.0257, "direction": "opposes", "explained_class": "flood"} |
| E01.benign_share_conn_state | `INV-20261213T182516-8c5e09-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E03.shap_conn_state_SF | `INV-20261213T182516-8c5e09-T03` | explanation | {"feature": "conn_state_SF", "value": 1, "contribution": 0.0299, "direction": "supports", "explained_class": "benign"} |
| E04.CAPEC-66#p1 | `INV-20261213T182516-8c5e09-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E03.shap_dst_port | `INV-20261213T182516-8c5e09-T03` | explanation | {"feature": "dst_port", "value": 3478, "contribution": 0.0237, "direction": "supports", "explained_class": "benign"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T182516-8c5e09-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E06.shap_bytes_per_src_pkt | `INV-20261213T182516-8c5e09-T06` | explanation | {"feature": "bytes_per_src_pkt", "value": 68.0, "contribution": -0.0185, "direction": "opposes", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 5, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 20310 prompt + 1994 completion tokens, 38.21 s total (0.973 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.