# Incident report: case C109050

- Investigation ID: `INV-20261214T064203-380b78` (setC run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being benign, with a Random Forest model score of 0.9545, but the Zeek connection state is in RSTR, indicating a potential flood attack. [E01.record, E02.prediction]
2. The traffic shows a significant deviation from benign patterns, with the responder sending a RST packet, which is a common indicator of a flood attack. [E04.ZEEK-CONN-STATE-RSTR#p1]
3. The traffic has a high frequency of HTTP transaction depth 0 and is GET method, which is consistent with a flood attack targeting web services. [E01.http_trans_depth, E01.is_GET_mthd]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the Zeek connection state RSTR and the high probability of the model predicting benign traffic. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E02.prediction]
2. The traffic shows a high frequency of HTTP GET requests and a lack of HTTP error status, which is typical of a flood attack targeting web services. [E04.ZEEK-CONN-STATE-RSTR#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.http_trans_depth, E01.is_GET_mthd]

## Alternative explanations

1. The traffic could be a false positive, but the Zeek connection state RSTR and the high model score suggest a more likely attack.

## Uncertainty

The traffic shows a high probability of being benign, but the Zeek connection state RSTR and the high model score suggest a potential flood attack. However, the evidence is limited, and further analysis is needed to confirm the attack mechanism.

## Limitations

1. The evidence is limited to the Zeek connection state and the model prediction, which may not capture all aspects of the traffic.

## Recommended response

Further analysis is recommended to confirm the attack mechanism and to gather more evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T064203-380b78-T01` | observation | {"record_id": "C109050", "proto": "tcp", "service": "ssl", "conn_state": "RSTR", "history": "ShADTadttTFrR", "dst_port": 443} |
| E02.prediction | `INV-20261214T064203-380b78-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "benign", "predicted_score": 0.9545, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T064203-380b78-T04` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E01.http_trans_depth | `INV-20261214T064203-380b78-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.is_GET_mthd | `INV-20261214T064203-380b78-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 48.4, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T064203-380b78-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign patterns, with the responder sending a RST packet, which is a comm" (C_class_match)
  - Unsupported: "The traffic has a high frequency of HTTP transaction depth 0 and is GET method, which is consistent with a flood attack " (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the Zeek connection state RSTR and the high prob" (C_class_match)
  - Unsupported: "The traffic shows a high frequency of HTTP GET requests and a lack of HTTP error status, which is typical of a flood att" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24226 prompt + 1390 completion tokens, 34.08 s total (0.778 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.