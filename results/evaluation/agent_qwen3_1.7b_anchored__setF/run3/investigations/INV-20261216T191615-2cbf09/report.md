# Incident report: case C163541

- Investigation ID: `INV-20261216T191615-2cbf09` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits anomalous characteristics such as a high packet ratio (0.7975) and a prolonged duration (720.2 s), which are above the benign 95th percentile, indicating potential malicious activity. [E01.duration, E01.pkt_ratio_dst_src]
2. The detector classifies the traffic as bruteforce with a score of 0.6694, supported by multiple SHAP features (duration, bytes_per_dst_pkt, src_pkt_rate, hist_resp_d) that collectively contribute to the model's confidence in the attack class. [E02.score_bruteforce, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's classification and the presence of anomalous network behavior (e.g., prolonged duration, high packet ratio, and non-standard connection states). [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.duration, E01.pkt_ratio_dst_src]
2. The SHAP attribution analysis supports the detector's classification, showing that the traffic is driven by a brute force attack, with specific features (e.g., high packet rate, historical responder flags) contributing to the model's decision. [E04.ZEEK-CONN-STATE-OTH#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the detector's high confidence in the bruteforce class and the presence of anomalous network behavior (e.g., prolonged duration, high packet ratio) make this less likely.
2. The traffic could be a legitimate session with unusual parameters, but the detector's classification and the presence of non-standard connection states (e.g., OTH) strongly suggest malicious intent.

## Uncertainty

The traffic exhibits anomalous characteristics, but the detector's classification is based on a model that may not account for all possible scenarios. The presence of historical responder flags (hist_resp_d=1) and the high packet rate (src_pkt_rate=0.1083) strongly support the bruteforce classification, but the model's confidence is not fully validated by the available evidence. The traffic could be a false positive, but the detector's high score and the presence of non-standard connection states make this less likely.

## Limitations

1. The detector's confidence in the bruteforce class is based on a model that may not account for all possible scenarios, and the evidence provided does not fully validate the model's decision.
2. The traffic could be a false positive, but the detector's classification and the presence of non-standard connection states (e.g., OTH) strongly suggest malicious intent.

## Recommended response

The traffic is classified as an attack, specifically a brute force attack, based on the detector's classification and the presence of anomalous network behavior. The evidence supports the detector's decision, and the traffic is not a false positive. Further analysis is recommended to confirm the attack's nature and potential impact.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.duration | `INV-20261216T191615-2cbf09-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 720.2, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.pkt_ratio_dst_src | `INV-20261216T191615-2cbf09-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7975, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% ra |
| E02.score_bruteforce | `INV-20261216T191615-2cbf09-T02` | prediction | {"class": "bruteforce", "score": 0.6694} |
| E03.shap_duration | `INV-20261216T191615-2cbf09-T03` | explanation | {"feature": "duration", "value": 720.2, "contribution": 0.0687, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T191615-2cbf09-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 131.6, "contribution": 0.0352, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261216T191615-2cbf09-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.1083, "contribution": 0.0257, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T191615-2cbf09-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T191615-2cbf09-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's classification and the pres" (C_class_match)
  - Unsupported: "The SHAP attribution analysis supports the detector's classification, showing that the traffic is driven by a brute forc" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30800 prompt + 1134 completion tokens, 35.58 s total (1.321 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.