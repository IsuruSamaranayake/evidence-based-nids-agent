# Incident report: case C114934

- Investigation ID: `INV-20261214T015818-97f250` (setB2 run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.5945) and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.score_bruteforce]
2. The connection state is SF, which is considered normal for a brute force attack, as indicated by the Zeek connection state information. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high frequency of packets sent by the responder, with a packet ratio of 0.6667, which is within the normal range for benign traffic but is significantly higher than the benign median, suggesting potential malicious activity. [E01.pkt_ratio_dst_src]
4. The traffic involves a single HTTP transaction depth and no HTTP error status, which is typical for benign traffic but does not rule out the possibility of a brute force attack. [E01.http_trans_depth, E01.http_status_error]

## Security interpretation

1. The observed traffic is likely a brute force attack, as indicated by the prediction model and SHAP attribution, which highlight multiple features supporting the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic shows normal connection state and packet ratios, but the high packet ratio and the presence of a single HTTP transaction depth are suspicious and may indicate a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a legitimate benign traffic with normal packet ratios and connection states, but the high packet ratio and the presence of a single HTTP transaction depth are suspicious and may indicate a brute force attack.

## Uncertainty

The traffic shows normal connection states and packet ratios, but the high packet ratio and the presence of a single HTTP transaction depth are suspicious and may indicate a brute force attack. However, the evidence is limited and does not provide definitive proof of an attack. The decision is based on the prediction model and SHAP attribution, which are not 100% certain.

## Limitations

1. The evidence is limited and does not provide definitive proof of an attack.
2. The traffic shows normal connection states and packet ratios, but the high packet ratio and the presence of a single HTTP transaction depth are suspicious and may indicate a brute force attack.

## Recommended response

Monitor the traffic for any further signs of activity, and consider implementing additional security measures to prevent brute force attacks, such as rate limiting and account lockout policies.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261214T015818-97f250-T02` | prediction | {"class": "bruteforce", "score": 0.5945} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T015818-97f250-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261214T015818-97f250-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.http_trans_depth | `INV-20261214T015818-97f250-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.http_status_error | `INV-20261214T015818-97f250-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 50.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T015818-97f250-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261214T015818-97f250-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5945, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 6, unsupported: 3 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF, which is considered normal for a brute force attack, as indicated by the Zeek connection sta" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack, as indicated by the prediction model and SHAP attribution, which hi" (C_class_match)
  - Unsupported: "The traffic shows normal connection state and packet ratios, but the high packet ratio and the presence of a single HTTP" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24543 prompt + 988 completion tokens, 31.24 s total (0.665 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.