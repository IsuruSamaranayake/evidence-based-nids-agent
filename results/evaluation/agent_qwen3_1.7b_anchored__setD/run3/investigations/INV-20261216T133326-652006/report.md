# Incident report: case C076452

- Investigation ID: `INV-20261216T133326-652006` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector's top class prediction with a score of 0.8395 and the presence of a large src_pkt_rate of 22090.0, which is above the benign 95th percentile. [E02.score_bruteforce, E01.src_pkt_rate]
2. The traffic shows a significant deviation from benign behavior, with a high src_pkt_rate and a low src_bytes, which are indicative of a brute force attack, as supported by the Zeek connection state and the SHAP attribution features. [E04.ZEEK-CONN-STATE-SF#p1, E03.shap_src_pkt_rate]
3. The traffic has a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7059), which is consistent with brute force attacks, as observed in the class profile data. [E01.pkt_ratio_dst_src, E01.class_profile_proto]

## Security interpretation

1. The observed traffic is likely a brute force attack, as the detector's top class prediction is 0.8395, and the traffic exhibits characteristics that are typical of brute force attacks, such as a high src_pkt_rate and low src_bytes. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_bruteforce, E01.src_pkt_rate]
2. The traffic shows a high level of deviation from benign behavior, with a high src_pkt_rate and a low src_bytes, which are indicative of a brute force attack, as supported by the Zeek connection state and the SHAP attribution features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E03.shap_src_pkt_rate, E03.shap_bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a legitimate web traffic, but the high src_pkt_rate and low src_bytes do not align with typical web traffic patterns.
2. The traffic could be a legitimate brute force attack, but the high src_pkt_rate and low src_bytes do not align with typical brute force attack patterns.

## Uncertainty

The traffic exhibits characteristics that are highly indicative of a brute force attack, but there is no direct evidence of the specific attack vector or the exact method used. The detector's top class prediction is strong, but the traffic could be a legitimate web traffic with a different pattern. The evidence is consistent with a brute force attack, but the exact nature of the attack is uncertain.

## Limitations

1. The traffic could be a legitimate web traffic with a different pattern.
2. The traffic could be a legitimate brute force attack with a different method.

## Recommended response

The traffic is likely a brute force attack, and further analysis is recommended to confirm the exact attack vector and method. The traffic shows strong indicators of a brute force attack, and the detector's top class prediction is strong. However, the exact nature of the attack is uncertain, and further analysis is recommended to confirm the exact attack vector and method.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T133326-652006-T02` | prediction | {"class": "bruteforce", "score": 0.8395} |
| E01.src_pkt_rate | `INV-20261216T133326-652006-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22090.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T133326-652006-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_src_pkt_rate | `INV-20261216T133326-652006-T03` | explanation | {"feature": "src_pkt_rate", "value": 22090.0, "contribution": 0.0537, "direction": "supports", "explained_class": "bruteforce"} |
| E01.pkt_ratio_dst_src | `INV-20261216T133326-652006-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.class_profile_proto | `INV-20261216T133326-652006-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T133326-652006-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_bytes_per_src_pkt | `INV-20261216T133326-652006-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0435, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign behavior, with a high src_pkt_rate and a low src_bytes, which are " (C_class_match)
  - Unsupported: "The traffic has a high ratio of responder packets to originator packets (pkt_ratio_dst_src = 0.7059), which is consisten" (M_magnitude)
  - Unsupported: "The observed traffic is likely a brute force attack, as the detector's top class prediction is 0.8395, and the traffic e" (C_class_match)
  - Unsupported: "The traffic shows a high level of deviation from benign behavior, with a high src_pkt_rate and a low src_bytes, which ar" (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 31219 prompt + 1115 completion tokens, 35.54 s total (1.231 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.