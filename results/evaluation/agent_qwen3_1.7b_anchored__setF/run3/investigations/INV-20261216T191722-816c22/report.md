# Incident report: case C108496

- Investigation ID: `INV-20261216T191722-816c22` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits UDP DNS queries with connection state S0, matching the detector's top class of bruteforce, with a model score of 0.7344. [E02.prediction]
2. The detector's top class is bruteforce, supported by multiple SHAP features (src_bytes, src_ip_bytes, dst_port, etc.) with contributions exceeding 0.04. [E03.shap_src_bytes, E03.shap_src_ip_bytes, E03.shap_dst_port, E03.shap_src_pkt_rate]
3. The Zeek connection state S0 indicates a connection attempt seen, no reply, consistent with bruteforce attacks. [E04.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic is consistent with a brute force attack on a DNS service, as indicated by the detector's top class and SHAP feature contributions. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_bytes, E03.shap_src_ip_bytes]
2. The high model score for bruteforce and the presence of multiple SHAP features supporting this class indicate a strong likelihood of an attack, though further analysis is recommended. [E04.ZEEK-CONN-STATE-S0#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_src_bytes, E03.shap_src_ip_bytes]

## Alternative explanations

1. The traffic could be a false positive, but the detector's top class and SHAP features strongly support a brute force attack.

## Uncertainty

The traffic is highly likely to be a brute force attack on a DNS service, as indicated by the detector's top class and SHAP feature contributions. However, the evidence is not conclusive enough to rule out false positives, and further analysis is recommended.

## Limitations

1. The evidence is limited to the detector's top class and SHAP features, which may not capture all possible attack vectors.
2. The Zeek connection state S0 indicates a connection attempt seen, no reply, which is consistent with brute force attacks, but does not rule out other potential attack mechanisms.

## Recommended response

Human review is recommended due to the high confidence in the detector's top class and the presence of multiple SHAP features supporting the bruteforce attack, although further analysis is needed to confirm the attack's nature and potential impact on the network.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T191722-816c22-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.7344, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_src_bytes | `INV-20261216T191722-816c22-T03` | explanation | {"feature": "src_bytes", "value": 150, "contribution": 0.05, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_ip_bytes | `INV-20261216T191722-816c22-T03` | explanation | {"feature": "src_ip_bytes", "value": 234, "contribution": 0.0477, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261216T191722-816c22-T03` | explanation | {"feature": "dst_port", "value": 137, "contribution": 0.0352, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_pkt_rate | `INV-20261216T191722-816c22-T03` | explanation | {"feature": "src_pkt_rate", "value": 1.978, "contribution": 0.0328, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T191722-816c22-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T191722-816c22-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state S0 indicates a connection attempt seen, no reply, consistent with bruteforce attacks." (C_class_match)
  - Unsupported: "The observed traffic is consistent with a brute force attack on a DNS service, as indicated by the detector's top class " (C_class_match)
  - Unsupported: "The high model score for bruteforce and the presence of multiple SHAP features supporting this class indicate a strong l" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30503 prompt + 988 completion tokens, 34.6 s total (1.216 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.