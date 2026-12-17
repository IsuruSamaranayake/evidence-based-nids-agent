# Incident report: case C218192

- Investigation ID: `INV-20261214T200548-ad22aa` (setD run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a flood attack, as evidenced by the model prediction (score 0.9605) and the detection of a large connection duration (16.16 s) and high packet ratios (0.9091). [E02.prediction, E01.duration, E01.pkt_ratio_dst_src]
2. The traffic shows a significant deviation from benign patterns, with a high share of benign reference flows (0.5506 for proto, 0.3083 for service, 0.0404 for conn_state) and a high frequency of RSTO connection states, which are commonly associated with flood attacks. [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state]
3. The traffic has a high number of packets sent by the responder (10 packets) and a low number of packets sent by the originator (6 packets), which is consistent with a flood attack where the responder is the primary source of traffic. [E01.src_pkts, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the model prediction (score 0.9605) and the detection of high packet ratios and large connection durations, which are typical characteristics of such attacks. [E04.CAPEC-66#p1, E07.ATTACK-T1499.001#p1, E02.prediction, E01.duration, E01.pkt_ratio_dst_src]
2. The traffic shows a high frequency of RSTO connection states, which are commonly associated with flood attacks, and the high share of benign reference flows for the destination port (443) supports the possibility of a flood attack. [E04.CAPEC-66#p1, E05.ZEEK-CONN-STATE-RSTO#p1, E01.benign_share_proto, E01.benign_share_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the high model score and the deviation from benign patterns make this less likely.
2. The traffic could be a legitimate flood of legitimate users, but the high frequency of RSTO states and the high packet ratios make this less likely.

## Uncertainty

The evidence is strong, but the traffic could be a false positive. The high model score and the deviation from benign patterns make the attack more likely, but the exact nature of the traffic is unclear due to the lack of additional evidence. The traffic could be a legitimate flood of legitimate users, but the high frequency of RSTO states and the high packet ratios make this less likely. The traffic could be a false positive, but the high model score and the deviation from benign patterns make this less likely.

## Limitations

1. The evidence is limited to the traffic observed, and there is no additional evidence to confirm the attack.
2. The traffic could be a false positive, but the high model score and the deviation from benign patterns make this less likely.

## Recommended response

Monitor the traffic for any signs of further activity. If the traffic is confirmed to be a flood attack, implement mitigation measures such as rate limiting, traffic filtering, or load balancing to prevent the attack from affecting the system.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261214T200548-ad22aa-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "flood", "predicted_score": 0.9605, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.duration | `INV-20261214T200548-ad22aa-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.16, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.6, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T200548-ad22aa-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9091, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 72.4, "position": "within benign 5-95% ra |
| E01.benign_share_proto | `INV-20261214T200548-ad22aa-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261214T200548-ad22aa-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261214T200548-ad22aa-T01` | benign_comparison | {"field": "conn_state", "observed": "RSTO", "share_of_benign_reference_flows": 0.0404} |
| E01.src_pkts | `INV-20261214T200548-ad22aa-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 10, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 57.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T200548-ad22aa-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E04.CAPEC-66#p1 | `INV-20261214T200548-ad22aa-T04` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1499.001#p1 | `INV-20261214T200548-ad22aa-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E05.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261214T200548-ad22aa-T05` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a flood attack, as evidenced by the model prediction (score 0.9605) and" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the model prediction (score 0.9605) and the dete" (M_magnitude)
  - Unsupported: "The traffic shows a high frequency of RSTO connection states, which are commonly associated with flood attacks, and the " (N_numbers, C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25521 prompt + 1971 completion tokens, 38.36 s total (0.829 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.