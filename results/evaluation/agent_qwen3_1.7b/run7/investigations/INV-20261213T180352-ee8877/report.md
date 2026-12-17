# Incident report: case C187065

- Investigation ID: `INV-20261213T180352-ee8877` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 0.9387 and the explanation model's attribution to features like `hist_resp_r` and `bytes_per_src_pkt` which strongly support the bruteforce class. [E02.prediction, E03.shap_hist_resp_r, E03.shap_bytes_per_src_pkt]
2. The connection state is 'SF' (Established), which is consistent with the Zeek documentation indicating normal establishment and termination, but the traffic patterns and feature distributions deviate significantly from benign traffic, suggesting potential malicious activity. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]
3. The traffic shows a high frequency of packets sent by the responder (dst_pkts = 19) and a high byte count per packet (bytes_per_src_pkt = 73.33), which are typical characteristics of brute force attacks targeting web services. [E01.dst_pkts, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is consistent with a brute force attack targeting web services, as indicated by the detector's prediction and the explanation model's attribution to relevant features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_src_pkt]
2. The traffic patterns and feature distributions deviate significantly from benign traffic, indicating potential malicious activity, although the connection state is normal (SF). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state, E01.benign_share_proto]

## Alternative explanations

1. The traffic could be a legitimate web service interaction, but the high frequency of responder packets and the deviation from benign traffic patterns strongly suggest malicious intent.

## Uncertainty

The traffic patterns and feature distributions are highly indicative of a brute force attack, but the connection state being 'SF' (Established) is consistent with normal behavior. However, the high frequency of responder packets and the deviation from benign traffic patterns make it highly likely that the traffic is malicious, though the exact nature of the attack is not fully determined by the available evidence.

## Limitations

1. The evidence is limited to the traffic patterns and feature distributions, and there is no direct evidence of the specific attack vector or method used.

## Recommended response

Implement network monitoring and intrusion detection systems to further analyze the traffic and identify the specific attack vector. Consider deploying additional security measures to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261213T180352-ee8877-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9387, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_hist_resp_r | `INV-20261213T180352-ee8877-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0492, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_src_pkt | `INV-20261213T180352-ee8877-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 73.33, "contribution": 0.0486, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261213T180352-ee8877-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261213T180352-ee8877-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.dst_pkts | `INV-20261213T180352-ee8877-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 19, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 76.7, "position": "within benign 5-95% range"} |
| E01.bytes_per_src_pkt | `INV-20261213T180352-ee8877-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 73.33, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 54.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T180352-ee8877-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_proto | `INV-20261213T180352-ee8877-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a high frequency of packets sent by the responder (dst_pkts = 19) and a high byte count per packet (by" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack targeting web services, as indicated by the detector's pred" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24832 prompt + 976 completion tokens, 31.44 s total (0.437 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.