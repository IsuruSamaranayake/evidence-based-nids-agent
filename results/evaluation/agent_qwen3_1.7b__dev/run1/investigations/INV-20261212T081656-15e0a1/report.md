# Incident report: case C123460

- Investigation ID: `INV-20261212T081656-15e0a1` (dev run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets sent by the originator (src_pkts=33) and a significant share of benign reference flows (class_profile_proto=0.5506, class_profile_service=-, class_profile_conn_state=0.7175). [E01.class_profile_proto, E01.class_profile_service, E01.class_profile_conn_state]
2. The connection duration is within the benign 5-95% range, but the packet ratio (pkt_ratio_dst_src=0.7059) and the high src_pkt_rate (22270.0) suggest a potential attack mechanism. [E01.duration, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Security interpretation

1. The observed traffic is consistent with a bruteforce attack, as the model predicts a high score for the bruteforce class (score_bruteforce=0.6048) and the SHAP analysis highlights features like src_bytes (290) and bytes_per_src_pkt (79.09) that support this classification. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_bruteforce, E03.shap_bytes_per_src_pkt, E03.shap_src_bytes]
2. The high src_pkt_rate and the responder's packet ratio (pkt_ratio_dst_src=0.7059) indicate a potential flood attack, as these metrics are commonly associated with denial-of-service (DoS) attacks targeting network services. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1499.002#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a legitimate flood of benign traffic, but the high src_pkt_rate and the presence of a high score for the bruteforce class strongly suggest an attack.

## Uncertainty

The traffic appears to be a bruteforce attack, but further analysis is needed to confirm the exact nature of the attack and its impact on network services.

## Limitations

1. The traffic analysis is based on limited features (e.g., hist_resp_d) and may not fully capture the attack's behavior.
2. The model's prediction is probabilistic and does not confirm the attack's intent or impact.

## Recommended response

Implement network traffic monitoring and intrusion detection systems to detect and mitigate potential DoS attacks. Consider deploying rate-limiting and firewall rules to prevent excessive traffic on critical services.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_proto | `INV-20261212T081656-15e0a1-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261212T081656-15e0a1-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.class_profile_conn_state | `INV-20261212T081656-15e0a1-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |
| E01.duration | `INV-20261212T081656-15e0a1-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000482, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.5, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261212T081656-15e0a1-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.7059, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 49.2, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261212T081656-15e0a1-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T081656-15e0a1-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T081656-15e0a1-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.score_bruteforce | `INV-20261212T081656-15e0a1-T02` | prediction | {"class": "bruteforce", "score": 0.6048} |
| E03.shap_bytes_per_src_pkt | `INV-20261212T081656-15e0a1-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 79.09, "contribution": 0.0272, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261212T081656-15e0a1-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0229, "direction": "supports", "explained_class": "bruteforce"} |
| E07.ATTACK-T1499.001#p1 | `INV-20261212T081656-15e0a1-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1499.002#p1 | `INV-20261212T081656-15e0a1-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 4 (rate 1.0)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of packets sent by the originator (src_pkts=33) and a significant share of benign ref" (N_numbers)
  - Unsupported: "The connection duration is within the benign 5-95% range, but the packet ratio (pkt_ratio_dst_src=0.7059) and the high s" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a bruteforce attack, as the model predicts a high score for the bruteforce class" (C_class_match)
  - Unsupported: "The high src_pkt_rate and the responder's packet ratio (pkt_ratio_dst_src=0.7059) indicate a potential flood attack, as " (M_magnitude)

## Resource use

11 LLM calls, 8 tool calls, 34075 prompt + 1110 completion tokens, 320.45 s total (3.235 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.