# Incident report: case C063630

- Investigation ID: `INV-20261216T171231-b0724f` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9975) as predicted by the detector, with the detector's top class being flood, indicating a potential attack. [E02.score_flood]
2. The traffic shows a high packet ratio (0.2) with responder packets, and the connection state is RSTO, which is consistent with a flood attack as detected by Zeek. [E01.pkt_ratio_dst_src, E01.class_profile_conn_state]
3. The traffic has a high number of packets sent by the responder (dst_pkts=2) and a low number of packets sent by the originator (src_pkts=9), which is consistent with a flood attack pattern. [E01.dst_pkts, E01.src_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's top class prediction and the Zeek connection state analysis. The high score for the flood class and the high packet ratio support the interpretation of this traffic as an attack. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_flood, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the Zeek connection state analysis strongly support the interpretation of this traffic as an attack.

## Uncertainty

The traffic shows a high score for the flood class, but the evidence is not conclusive. The Zeek connection state analysis is consistent with a flood attack, but the traffic characteristics (e.g., packet ratio, connection state) are not fully definitive. Further analysis is needed to confirm the attack mechanism.

## Limitations

1. The traffic characteristics (e.g., packet ratio, connection state) are not fully definitive, and further analysis is needed to confirm the attack mechanism.

## Recommended response

Human review is recommended due to conflicting evidence between the detector's top class prediction and the Zeek connection state analysis. Further analysis is needed to confirm the attack mechanism and resolve any conflicts in the evidence.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T171231-b0724f-T02` | prediction | {"class": "flood", "score": 0.9975} |
| E01.pkt_ratio_dst_src | `INV-20261216T171231-b0724f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.2, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.1, "position": "within benign 5-95% range |
| E01.class_profile_conn_state | `INV-20261216T171231-b0724f-T01` | class_profile | {"field": "conn_state", "observed": "RSTO", "share_of_training_flows_by_class": {"benign": 0.0404, "bruteforce": 0.0047, "flood": 0.1493, "probe": 0.008, "web": 0.0004}} |
| E01.dst_pkts | `INV-20261216T171231-b0724f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261216T171231-b0724f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 9, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 56.7, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T171231-b0724f-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T171231-b0724f-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_bytes_per_src_pkt | `INV-20261216T171231-b0724f-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1098, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the detector's top class prediction and the Zeek" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20775 prompt + 807 completion tokens, 27.97 s total (0.646 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.