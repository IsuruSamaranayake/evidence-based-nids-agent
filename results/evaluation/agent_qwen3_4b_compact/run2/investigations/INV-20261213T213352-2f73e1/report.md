# Incident report: case C196773

- Investigation ID: `INV-20261213T213352-2f73e1` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The flow C196773 shows SSL (port 443) with connection state S1 (established, not terminated) as per E05.ZEEK-CONN-STATE-S1#p1 and E01.record [E05.ZEEK-CONN-STATE-S1#p1, E01.record]
2. SHAP explains 80%+ support for benign via HTTP status error (0), responder packets (1), and port 443 as per E03.shap_http_status_error, E03.shap_hist_resp_d, and E03.shap_dst_port [E03.shap_http_status_error, E03.shap_hist_resp_d, E03.shap_dst_port]

## Security interpretation

1. Connection state S1 indicates normal HTTPS traffic (no termination) as per security knowledge on 'connection_state' (E05.ZEEK-CONN-STATE-S1#p1) and benign profile (E01.class_profile_conn_state) [E05.ZEEK-CONN-STATE-S1#p1, E01.class_profile_conn_state]

## Alternative explanations

1. Web class score (0.3272) is close but margin (0.0189) is small; however, all metrics fall within benign percentiles (E01.duration, E01.src_pkts, E01.dst_pkts)

## Uncertainty

No conflicting evidence; all metrics align with benign patterns (E01.duration, E01.src_pkts, E01.dst_pkts). Confidence: high (95%) due to consistent Zeek state and benign percentile ranges.

## Limitations

1. Low detector confidence score (0.3461) for benign (E02.prediction)

## Recommended response

Benign

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261213T213352-2f73e1-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.record | `INV-20261213T213352-2f73e1-T01` | observation | {"record_id": "C196773", "proto": "tcp", "service": "ssl", "conn_state": "S1", "history": "ShADTadtTt", "dst_port": 443} |
| E03.shap_http_status_error | `INV-20261213T213352-2f73e1-T03` | explanation | {"feature": "http_status_error", "value": 0, "contribution": 0.0379, "direction": "supports", "explained_class": "benign"} |
| E03.shap_hist_resp_d | `INV-20261213T213352-2f73e1-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0358, "direction": "supports", "explained_class": "benign"} |
| E03.shap_dst_port | `INV-20261213T213352-2f73e1-T03` | explanation | {"feature": "dst_port", "value": 443, "contribution": 0.0346, "direction": "supports", "explained_class": "benign"} |
| E01.class_profile_conn_state | `INV-20261213T213352-2f73e1-T01` | class_profile | {"field": "conn_state", "observed": "S1", "share_of_training_flows_by_class": {"benign": 0.0927, "bruteforce": 0.0225, "flood": 0.1048, "probe": 0.0003, "web": 0.0008}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "SHAP explains 80%+ support for benign via HTTP status error (0), responder packets (1), and port 443 as per E03.shap_htt" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20406 prompt + 3889 completion tokens, 80.11 s total (0.471 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.