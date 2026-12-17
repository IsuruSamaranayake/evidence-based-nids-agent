# Incident report: case C153890

- Investigation ID: `INV-20261214T092757-3ef742` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **BENIGN** | none | low |

## Key findings (observed behaviour and model evidence)

1. The connection used UDP over DNS with a normal state 'SF' (established and terminated), matching 0.7175 of benign reference flows (E01.benign_share_conn_state). [E01.benign_share_conn_state, E04.ZEEK-CONN-STATE-SF#p1]
2. The packet exchange (2 packets each way) and byte counts (142/626) are within the benign 5-95% range for DNS traffic (E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes). [E01.src_pkts, E01.dst_pkts, E01.src_ip_bytes, E01.dst_ip_bytes]

## Security interpretation

1. The low packet rate (478.9 packets/sec) is atypical for benign DNS traffic but aligns with the model’s benign classification due to the absence of attack-specific patterns (e.g., repeated queries, high volume). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.src_pkt_rate, E02.score_benign, E02.score_bruteforce]
2. The model’s SHAP analysis supports benign classification primarily through features like `dst_port=53` and `byte_ratio_dst_src=4.378`, which are common in legitimate DNS interactions (E03.shap_dst_port, E03.shap_byte_ratio_dst_src). [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-S1#p1, E03.shap_dst_port, E03.shap_byte_ratio_dst_src]

## Alternative explanations

1. The high packet rate (478.9 packets/sec) could theoretically represent a legitimate but unusually fast DNS query (e.g., a high-resolution lookup), though this is rare in the reference data.
2. The model’s benign prediction may reflect the absence of attack-specific patterns (e.g., SYN floods, repeated authentication attempts) despite the elevated rate.

## Uncertainty

The assessment is uncertain due to conflicting evidence: while the connection state and byte counts align with benign DNS traffic, the packet rate (478.9 packets/sec) is outside the benign 5-95% range but still within the model’s benign percentile (90.6th). The benign score (0.5531) is only slightly higher than bruteforce (0.3081), and no definitive attack signatures (e.g., `hist_orig_D` + repeated queries) are present. A human expert review is recommended for further validation.

## Limitations

1. No additional context on the source or destination IP addresses or geographic location.
2. The model’s SHAP explanation does not account for real-world factors like DNS cache behavior or network latency.

## Recommended response

Monitor the connection for repeated or escalated DNS queries. If no further activity is observed, classify as benign. If the rate persists or additional patterns emerge, escalate for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_conn_state | `INV-20261214T092757-3ef742-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T092757-3ef742-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_pkts | `INV-20261214T092757-3ef742-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T092757-3ef742-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261214T092757-3ef742-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 142, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 31.4, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261214T092757-3ef742-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 626, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 52.0, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T092757-3ef742-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T092757-3ef742-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 478.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 90.6, "position": "within benign 5-95% range"} |
| E02.score_benign | `INV-20261214T092757-3ef742-T02` | prediction | {"class": "benign", "score": 0.5531} |
| E02.score_bruteforce | `INV-20261214T092757-3ef742-T02` | prediction | {"class": "bruteforce", "score": 0.3081} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261214T092757-3ef742-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E03.shap_dst_port | `INV-20261214T092757-3ef742-T03` | explanation | {"feature": "dst_port", "value": 53, "contribution": 0.0256, "direction": "supports", "explained_class": "benign"} |
| E03.shap_byte_ratio_dst_src | `INV-20261214T092757-3ef742-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 4.378, "contribution": 0.0253, "direction": "supports", "explained_class": "benign"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 6 tool calls, 18179 prompt + 1430 completion tokens, 37.03 s total (0.661 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.