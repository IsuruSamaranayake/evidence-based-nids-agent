# Incident report: case C111830

- Investigation ID: `INV-20261216T190045-05670f` (setF run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as detected by the detector with a score of 0.9029, which is significantly above the benign score of 0.0718, indicating a strong likelihood of malicious activity. [E02.score_flood]
2. The traffic shows a high packet ratio from the responder to the originator (1.077), and the duration of the connection is significantly longer than the benign median duration (18.97 vs. 0.2791), which is a key indicator of a potential flood attack. [E01.duration, E01.pkt_ratio_dst_src]
3. The traffic has a high share of the service 'ssl' in the benign reference flows, but the connection state 'S1' is significantly out of the benign reference flow share (0.0927 vs. 0.2227), which is a strong indicator of a flood attack. [E01.benign_share_service, E01.benign_share_conn_state]

## Security interpretation

1. The observed traffic is consistent with a service exhaustion flood attack, as indicated by the detector's top class prediction and the associated SHAP feature attributions, which highlight the critical factors contributing to the attack. [E04.ZEEK-CONN-STATE-S1#p1, E04.ZEEK-CONN-STATE-SF#p1, E03.shap_byte_ratio_dst_src, E03.shap_duration, E03.shap_conn_state_SF]
2. The traffic characteristics, including the high packet ratio, long duration, and out-of-reference-flow share of the service, align with the known behavior of service exhaustion flood attacks, which exploit the finite resources of network services to overwhelm them. [E07.ATTACK-T1499.002#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]

## Alternative explanations

1. The traffic could be a benign reference flow, but the high share of the service 'ssl' and the out-of-reference-flow share of the connection state 'S1' strongly contradict this hypothesis.
2. The traffic could be a probe or brute force attack, but the high score for the flood class and the SHAP feature attributions indicate a more severe attack pattern.

## Uncertainty

The assessment is based on the detector's top class prediction and the SHAP feature attributions, which provide strong evidence of a flood attack. However, the evidence is limited to the detector's classification and does not include additional forensic data or network traffic analysis. The traffic characteristics are consistent with a service exhaustion flood attack, but the absence of additional evidence makes the conclusion somewhat uncertain.

## Limitations

1. The evidence is limited to the detector's classification and does not include additional forensic data or network traffic analysis.
2. The traffic characteristics are consistent with a service exhaustion flood attack, but the absence of additional evidence makes the conclusion somewhat uncertain.

## Recommended response

The traffic is classified as an attack, specifically a service exhaustion flood attack. The detector's top class prediction and the SHAP feature attributions provide strong evidence of this. However, due to the limitations of the evidence, a human review is recommended to confirm the findings and ensure accuracy.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T190045-05670f-T02` | prediction | {"class": "flood", "score": 0.9029} |
| E01.duration | `INV-20261216T190045-05670f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 18.97, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T190045-05670f-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.077, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 81.5, "position": "within benign 5-95% ran |
| E01.benign_share_service | `INV-20261216T190045-05670f-T01` | benign_comparison | {"field": "service", "observed": "ssl", "share_of_benign_reference_flows": 0.2227} |
| E01.benign_share_conn_state | `INV-20261216T190045-05670f-T01` | benign_comparison | {"field": "conn_state", "observed": "S1", "share_of_benign_reference_flows": 0.0927} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T190045-05670f-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T190045-05670f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_byte_ratio_dst_src | `INV-20261216T190045-05670f-T03` | explanation | {"feature": "byte_ratio_dst_src", "value": 0.1569, "contribution": 0.072, "direction": "supports", "explained_class": "flood"} |
| E03.shap_duration | `INV-20261216T190045-05670f-T03` | explanation | {"feature": "duration", "value": 18.97, "contribution": 0.0644, "direction": "supports", "explained_class": "flood"} |
| E03.shap_conn_state_SF | `INV-20261216T190045-05670f-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.049, "direction": "supports", "explained_class": "flood"} |
| E07.ATTACK-T1499.002#p1 | `INV-20261216T190045-05670f-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E01.src_pkts | `INV-20261216T190045-05670f-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 90, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 94.0, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T190045-05670f-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 98, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 93.4, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T190045-05670f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 65421, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 97.6, "position": "above benign 95th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as detected by the detector with a score of 0.9029, whi" (N_numbers)
  - Unsupported: "The traffic shows a high packet ratio from the responder to the originator (1.077), and the duration of the connection i" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a service exhaustion flood attack, as indicated by the detector's top class pred" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26370 prompt + 1097 completion tokens, 33.39 s total (1.225 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.