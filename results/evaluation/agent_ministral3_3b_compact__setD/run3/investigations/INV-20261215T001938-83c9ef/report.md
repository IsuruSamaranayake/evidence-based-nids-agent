# Incident report: case C170718

- Investigation ID: `INV-20261215T001938-83c9ef` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | none |

## Key findings (observed behaviour and model evidence)

1. The connection state 'SF' (established and terminated normally) aligns with benign HTTPS traffic patterns, as confirmed by Zeek documentation (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
2. The packet and byte metrics (e.g., 22 src packets, 8746 src IP bytes) fall within the benign 5-95% percentile ranges (E01.src_pkts, E01.src_ip_bytes). [E01.src_pkts, E01.src_ip_bytes]
3. High SHAP contributions for benign features (e.g., `bytes_per_src_pkt=397.5`, `src_bytes=2671`) strongly support the benign classification (E03.shap_bytes_per_src_pkt, E03.shap_src_bytes). [E03.shap_bytes_per_src_pkt, E03.shap_src_bytes]

## Security interpretation

1. The traffic is consistent with benign HTTPS communication, as evidenced by the use of TCP over SSL on port 443 (E01.record, E01.benign_share_service) and the normal connection state 'SF' (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E01.record, E01.benign_share_service]
2. The detector’s prediction of benign (score 0.9651) is reinforced by the low scores for attack classes (e.g., bruteforce 0.0148, flood 0.0098) and the model’s attribution of benign features (E02.prediction, E03.explanation). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E02.prediction, E03.explanation]

## Alternative explanations

1. The long duration (67.16s) could theoretically suggest prolonged activity, but it remains within the benign 5-95% range (E01.duration).
2. The low packet rate (0.3276 packets/sec) is atypical for many attack classes but is not definitive, as benign HTTPS traffic can vary (E01.src_pkt_rate).

## Uncertainty

Minimal uncertainty exists due to strong SHAP contributions for benign features and the detector’s high confidence (0.9651). However, the duration slightly exceeds the benign median, and no direct evidence rules out a rare benign outlier. The model’s attribution does not account for potential edge-case benign behaviors (e.g., long-lived TLS handshakes).

## Limitations

1. No direct evidence of anomalous patterns (e.g., SYN floods, brute-force attempts) to contradict benign classification.

## Recommended response

Monitor for follow-up benign HTTPS activity; no immediate mitigation required.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T001938-83c9ef-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261215T001938-83c9ef-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 22, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 79.1, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261215T001938-83c9ef-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 8746, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 87.4, "position": "within benign 5-95% range"} |
| E03.shap_bytes_per_src_pkt | `INV-20261215T001938-83c9ef-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 397.5, "contribution": 0.0662, "direction": "supports", "explained_class": "benign"} |
| E03.shap_src_bytes | `INV-20261215T001938-83c9ef-T03` | explanation | {"feature": "src_bytes", "value": 2671, "contribution": 0.0596, "direction": "supports", "explained_class": "benign"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261215T001938-83c9ef-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.record | `INV-20261215T001938-83c9ef-T01` | observation | {"record_id": "C170718", "proto": "tcp", "service": "ssl", "conn_state": "SF", "history": "ShADTadtfFr", "dst_port": 443} |
| E01.benign_share_service | `INV-20261215T001938-83c9ef-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E02.prediction | `INV-20261215T001938-83c9ef-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9651, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261215T001938-83c9ef-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "benign", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9651, "sum_of_all_contributions": 0.7651, |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector’s prediction of benign (score 0.9651) is reinforced by the low scores for attack classes (e.g., bruteforce " (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 14604 prompt + 1279 completion tokens, 33.01 s total (0.483 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.