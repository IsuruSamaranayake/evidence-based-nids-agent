# Incident report: case C166450

- Investigation ID: `INV-20261213T181342-ca5863` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection rejection (REJ) with a high probability of being a probe attack, as indicated by the SHAP model's strong support for the probe class. [E03.shap_conn_state_REJ, E03.shap_hist_resp_d, E03.shap_duration, E03.shap_src_pkt_rate]
2. The traffic shows a high rate of packets sent by the originator (src_pkt_rate = 925.9) and a low rate of packets sent by the responder (dst_pkt_rate = 5), which is consistent with a probe attack targeting open ports. [E01.src_pkt_rate, E01.dst_pkts]
3. The traffic has a high share of benign reference flows in the probe class (0.987) and a low share in the web class (0.0), indicating a targeted probe attack on specific services. [E01.class_profile_proto, E01.class_profile_service]
4. The connection duration is extremely short (8e-05 s), which is below the benign 5th percentile, suggesting a highly targeted and rapid probe attack. [E01.duration, E01.bytes_per_src_pkt]

## Security interpretation

1. The observed traffic is highly likely a probe attack targeting open ports on a remote host, as indicated by the SHAP model's strong support for the probe class and the high share of benign reference flows in the probe class. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E02.score_probe, E03.shap_conn_state_REJ]
2. The traffic exhibits characteristics of a probe attack, including a high rate of packets sent by the originator and a low rate of packets sent by the responder, which is typical of probe attacks targeting open ports on remote hosts. [E04.CAPEC-300#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive, but the high share of benign reference flows in the probe class and the strong support from the SHAP model make this less likely.
2. The traffic could be a legitimate probe attack targeting a specific service, as indicated by the high share of benign reference flows in the probe class.

## Uncertainty

The traffic is highly likely a probe attack targeting open ports on a remote host, but the exact target service and the nature of the attack are not fully determined. The evidence is strong, but the lack of additional context makes it difficult to determine the exact nature of the attack.

## Limitations

1. The evidence is limited to the observed traffic and does not include additional context such as the target host or the nature of the service being targeted.
2. The SHAP model's interpretation is based on the observed traffic and does not account for potential variations in the traffic pattern.

## Recommended response

Monitor the traffic for any changes or additional patterns that may indicate a more sophisticated attack. Consider implementing additional network monitoring and intrusion detection systems to detect any potential exploitation of the target service.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.shap_conn_state_REJ | `INV-20261213T181342-ca5863-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1057, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261213T181342-ca5863-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0651, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261213T181342-ca5863-T03` | explanation | {"feature": "duration", "value": 8e-05, "contribution": 0.0651, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261213T181342-ca5863-T03` | explanation | {"feature": "src_pkt_rate", "value": 925.9, "contribution": 0.0477, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261213T181342-ca5863-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T181342-ca5863-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.class_profile_proto | `INV-20261213T181342-ca5863-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_service | `INV-20261213T181342-ca5863-T01` | class_profile | {"field": "service", "observed": "-", "share_of_training_flows_by_class": {"benign": 0.3083, "bruteforce": 0.2232, "flood": 0.8448, "probe": 0.9862, "web": 0.0089}} |
| E01.duration | `INV-20261213T181342-ca5863-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261213T181342-ca5863-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261213T181342-ca5863-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261213T181342-ca5863-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E02.score_probe | `INV-20261213T181342-ca5863-T02` | prediction | {"class": "probe", "score": 0.9971} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 6 tool calls, 23761 prompt + 2009 completion tokens, 37.34 s total (0.837 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.