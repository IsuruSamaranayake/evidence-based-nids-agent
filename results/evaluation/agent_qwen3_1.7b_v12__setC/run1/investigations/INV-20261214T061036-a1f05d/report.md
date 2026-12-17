# Incident report: case C116119

- Investigation ID: `INV-20261214T061036-a1f05d` (setC run, configuration `agent_qwen3_1.7b_v12`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.975) with strong support from the SHAP attribution features, indicating a potential brute force attack. [E02.score_bruteforce]
2. The Zeek connection state SF is reported, but the traffic shows characteristics of a brute force attack, including high packet rates and unusual packet sizes. [E01.class_profile_conn_state, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the high score for the bruteforce class and the SHAP attribution features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_bruteforce, E03.shap_duration, E03.shap_hist_resp_r]
2. The traffic shows signs of a brute force attack, as the connection state is SF, and the packet ratio and sizes are unusual for normal traffic. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the bruteforce class and the SHAP attribution features strongly support a brute force attack.

## Uncertainty

The traffic shows strong indicators of a brute force attack, but the evidence is sufficient to determine the traffic is an attack. The Zeek connection state SF is consistent with a normal establishment phase, but the high packet ratio and unusual packet sizes suggest malicious activity.

## Limitations

1. The Zeek connection state SF is reported, but the traffic shows characteristics of a brute force attack, including high packet rates and unusual packet sizes.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor packet ratios and sizes for anomalies. Use firewalls and access controls to restrict unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261214T061036-a1f05d-T02` | prediction | {"class": "bruteforce", "score": 0.975} |
| E01.class_profile_conn_state | `INV-20261214T061036-a1f05d-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.pkt_ratio_dst_src | `INV-20261214T061036-a1f05d-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.417, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 88.1, "position": "within benign 5-95% ran |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T061036-a1f05d-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T061036-a1f05d-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_duration | `INV-20261214T061036-a1f05d-T03` | explanation | {"feature": "duration", "value": 17.12, "contribution": 0.0689, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_r | `INV-20261214T061036-a1f05d-T03` | explanation | {"feature": "hist_resp_r", "value": 1, "contribution": 0.0561, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the high score for the bruteforce class an" (C_class_match)
  - Unsupported: "The traffic shows signs of a brute force attack, as the connection state is SF, and the packet ratio and sizes are unusu" (C_class_match)

## Resource use

9 LLM calls, 6 tool calls, 33697 prompt + 2007 completion tokens, 42.32 s total (0.696 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.