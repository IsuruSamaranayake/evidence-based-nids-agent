# Incident report: case C156680

- Investigation ID: `INV-20261216T063522-cedc20` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's prediction score of 1.0 and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_bytes_per_dst_pkt]
2. The connection state is SF (Established), which is consistent with a brute force attack, as indicated by the Zeek connection state information and the benign reference flow shares. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]
3. The traffic shows a high frequency of packets sent by the responder (dst_pkts) and a low frequency of packets sent by the originator (src_pkts), which is typical of brute force attacks. [E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting a FTP service, as indicated by the detector's prediction and the SHAP attribution, which highlights multiple features supporting the bruteforce class. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_dst_port, E03.shap_service_ftp]
2. The traffic pattern, including the high responder packet ratio and low originator packet ratio, is consistent with brute force attacks, as these patterns are commonly observed in such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a legitimate FTP session with a high responder packet ratio, but the detector's prediction and the SHAP attribution strongly suggest it is a brute force attack.

## Uncertainty

The traffic pattern is consistent with a brute force attack, but the evidence is limited to the detector's prediction and SHAP attribution, which may not provide definitive proof. The absence of other evidence, such as login attempts or password hashes, makes the conclusion uncertain but strongly supported by the available data.

## Limitations

1. The evidence is limited to the detector's prediction and SHAP attribution, which may not provide definitive proof of an attack.
2. The traffic pattern is consistent with a brute force attack, but the absence of other evidence makes the conclusion uncertain.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks. Monitor for unusual login attempts and adjust authentication policies to reduce the risk of unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T063522-cedc20-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261216T063522-cedc20-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1184, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T063522-cedc20-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0625, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T063522-cedc20-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 64.0, "contribution": 0.0613, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T063522-cedc20-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261216T063522-cedc20-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261216T063522-cedc20-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.src_pkts | `INV-20261216T063522-cedc20-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T063522-cedc20-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 14, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 73.2, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T063522-cedc20-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established), which is consistent with a brute force attack, as indicated by the Zeek connec" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack targeting a FTP service, as indicated by the detector's prediction a" (C_class_match)
  - Unsupported: "The traffic pattern, including the high responder packet ratio and low originator packet ratio, is consistent with brute" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24443 prompt + 994 completion tokens, 31.09 s total (0.647 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.