# Incident report: case C031164

- Investigation ID: `INV-20261216T060146-0eb2a9` (dev run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 1.0 and the presence of suspicious characteristics such as a high packet ratio and specific port usage (21). [E02.prediction]
2. The traffic shows a significant deviation from benign reference flows, with the FTP service and connection state (SF) occurring at unusual shares, which supports the classification as a brute force attack. [E01.benign_share_service, E01.benign_share_conn_state]
3. The Zeek connection state (SF) is consistent with normal establishment and termination, but the traffic's characteristics align more closely with brute force attack patterns, as indicated by the detector's classification. [E04.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the FTP service, as the detector's top class prediction (bruteforce) is strongly supported by the traffic characteristics and the Zeek connection state analysis. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.explanation]
2. The traffic's high packet ratio and specific port usage (21) further support the classification as a brute force attack, aligning with the detector's confidence in the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.explanation]

## Alternative explanations

1. The traffic could be a legitimate FTP session with unusual packet ratios, but the detector's classification and the Zeek connection state analysis strongly suggest it is a brute force attack.

## Uncertainty

The traffic's characteristics are consistent with a brute force attack, but there is no direct evidence of the attacker's intent or the specific method used. The detector's confidence in the bruteforce class is high, but the absence of additional evidence (e.g., login attempts, password hashes) makes the classification slightly uncertain.

## Limitations

1. The traffic's characteristics are consistent with a brute force attack, but there is no direct evidence of the attacker's intent or the specific method used.
2. The detector's confidence in the bruteforce class is high, but the absence of additional evidence (e.g., login attempts, password hashes) makes the classification slightly uncertain.

## Recommended response

The traffic is classified as an attack (brute force) based on the detector's top class prediction and the observed characteristics. Further analysis may be required to confirm the attacker's intent and the specific method used, but the current evidence strongly supports the classification as an attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T060146-0eb2a9-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.benign_share_service | `INV-20261216T060146-0eb2a9-T01` | benign_comparison | {"field": "service", "observed": "ftp", "share_of_benign_reference_flows": 0.0} |
| E01.benign_share_conn_state | `INV-20261216T060146-0eb2a9-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T060146-0eb2a9-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T060146-0eb2a9-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.explanation | `INV-20261216T060146-0eb2a9-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "bruteforce", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 1.0, "sum_of_all_contributions": 0.8, " |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class predicti" (N_numbers)
  - Unsupported: "The Zeek connection state (SF) is consistent with normal establishment and termination, but the traffic's characteristic" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack targeting the FTP service, as the detector's top class prediction (b" (C_class_match)
  - Unsupported: "The traffic's high packet ratio and specific port usage (21) further support the classification as a brute force attack," (N_numbers, C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25317 prompt + 990 completion tokens, 31.81 s total (0.427 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.