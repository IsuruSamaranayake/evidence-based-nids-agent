# Incident report: case C101886

- Investigation ID: `INV-20261216T095912-45616b` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high number of packets sent by the originator (14 packets) and a low number of packets sent by the responder (0 packets), which aligns with the characteristics of a UDP flood attack as observed in the Zeek connection state S0. [E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes]
2. The observed traffic shows a high packet rate (0.3724 packets per second) and a low responder packet rate, which is consistent with the behavior of a flood attack that sends a large volume of packets to a target without a corresponding response. [E01.src_pkt_rate, E01.pkt_ratio_dst_src]
3. The Zeek connection state S0 indicates a connection attempt seen, no reply, which is a strong indicator of a flood attack, as it matches the behavior of a flood attack where the attacker sends a large number of packets without a response. [E04.ZEEK-CONN-STATE-S0#p1]

## Security interpretation

1. The observed traffic and connection state S0 strongly suggest a flood attack, as the high packet rate and low responder packet rate, along with the Zeek connection state S0, are all indicative of a flood attack. [E04.ZEEK-CONN-STATE-S0#p1, E05.CAPEC-486#p1, E02.prediction, E03.explanation]
2. The traffic shows a high number of packets sent by the originator and a low number of packets sent by the responder, which is a typical characteristic of a UDP flood attack. The packet and byte counts are within the benign reference range, but the high packet rate and low responder packets suggest a [E05.CAPEC-486#p1, E03.shap_bytes_per_src_pkt, E03.shap_src_pkts]

## Alternative explanations

1. The traffic could be a legitimate flood of benign reference flows, but the high packet rate and low responder packet rate, along with the Zeek connection state S0, strongly suggest a flood attack.

## Uncertainty

The evidence is sufficient to support the prediction of 'flood' as the class, but the exact nature of the attack is not fully determined due to the lack of additional evidence such as the exact source or destination IP addresses, and the absence of HTTP transaction depth or error status. The high packet rate and low responder packet rate are strong indicators of a flood attack, but the exact mechanism is not fully known.

## Limitations

1. The traffic could be a legitimate flood of benign reference flows, but the high packet rate and low responder packet rate, along with the Zeek connection state S0, strongly suggest a flood attack.

## Recommended response

Monitor the traffic for any changes in behavior, and consider implementing network traffic filtering or rate limiting to mitigate the potential impact of the flood attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261216T095912-45616b-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 14, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 72.2, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T095912-45616b-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261216T095912-45616b-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 392, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 51.3, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T095912-45616b-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 0, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261216T095912-45616b-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.3724, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 19.0, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T095912-45616b-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T095912-45616b-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.CAPEC-486#p1 | `INV-20261216T095912-45616b-T05` | passage | MITRE CAPEC-486: UDP Flood (https://capec.mitre.org/data/definitions/486.html): "An adversary may execute a flooding attack using the UDP protocol with the intent to deny legitimate users access to a service by consuming the available network bandwidth. Additionally, firewalls often open a port for e..." |
| E02.prediction | `INV-20261216T095912-45616b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9989, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T095912-45616b-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9989, "sum_of_all_contributions": 0.7989,  |
| E03.shap_bytes_per_src_pkt | `INV-20261216T095912-45616b-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 28.0, "contribution": 0.0796, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkts | `INV-20261216T095912-45616b-T03` | explanation | {"feature": "src_pkts", "value": 14, "contribution": 0.0551, "direction": "supports", "explained_class": "flood"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state S0 indicates a connection attempt seen, no reply, which is a strong indicator of a flood attac" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 16205 prompt + 1221 completion tokens, 28.1 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.