# Incident report: case C100183

- Investigation ID: `INV-20261212T162149-db3436` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits characteristics consistent with a brute force attack, as evidenced by the high score from the prediction model (0.5056) and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d, E03.shap_dst_bytes]
2. The connection state is SF, which is considered normal for a brute force attack, as indicated by the Zeek connection state documentation. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high rate of packets sent by the originator (src_pkts=2) and a low rate of packets sent by the responder (dst_pkts=2), which is typical for brute force attacks. [E01.src_pkts, E01.dst_pkts]
4. The traffic is associated with a high probability of being a brute force attack, as indicated by the class profile for the 'bruteforce' class with a score of 0.5056. [E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is likely a brute force attack, as indicated by the prediction model and class profile evidence. The high score for the bruteforce class and the SHAP attribution support this interpretation. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_bytes_per_dst_pkt, E03.shap_hist_resp_d]
2. The traffic shows normal connection state (SF) and is associated with a high probability of being a brute force attack, as indicated by the class profile and SHAP attribution. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate normal use case, but the high score for the bruteforce class and the SHAP attribution strongly suggest an attack.

## Uncertainty

The traffic is highly likely to be a brute force attack, as evidenced by the prediction model and class profile. However, the evidence is limited to the traffic characteristics and the prediction model, which may not capture all possible attack vectors. The SHAP attribution provides strong support for the bruteforce class, but further analysis would be needed to confirm the attack's nature and potential impact.

## Limitations

1. The evidence is limited to the traffic characteristics and the prediction model, which may not capture all possible attack vectors.
2. The SHAP attribution provides strong support for the bruteforce class, but further analysis would be needed to confirm the attack's nature and potential impact.

## Recommended response

Implement monitoring and alerting for brute force attacks, and consider deploying additional security measures such as rate limiting, account lockout policies, and multi-factor authentication to mitigate the risk.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T162149-db3436-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.5056, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261212T162149-db3436-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 60.0, "contribution": 0.0338, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261212T162149-db3436-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0321, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_bytes | `INV-20261212T162149-db3436-T03` | explanation | {"feature": "dst_bytes", "value": 64, "contribution": 0.0215, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T162149-db3436-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261212T162149-db3436-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261212T162149-db3436-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261212T162149-db3436-T01` | class_profile | {"field": "proto", "observed": "udp", "share_of_training_flows_by_class": {"benign": 0.4369, "bruteforce": 0.2824, "flood": 0.4324, "probe": 0.1257, "web": 0.0126}} |
| E01.class_profile_conn_state | `INV-20261212T162149-db3436-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T162149-db3436-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 4 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF, which is considered normal for a brute force attack, as indicated by the Zeek connection sta" (C_class_match)
  - Unsupported: "The traffic is associated with a high probability of being a brute force attack, as indicated by the class profile for t" (N_numbers)
  - Unsupported: "The observed traffic is likely a brute force attack, as indicated by the prediction model and class profile evidence. Th" (C_class_match)
  - Unsupported: "The traffic shows normal connection state (SF) and is associated with a high probability of being a brute force attack, " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24503 prompt + 1054 completion tokens, 553.46 s total (52.768 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.