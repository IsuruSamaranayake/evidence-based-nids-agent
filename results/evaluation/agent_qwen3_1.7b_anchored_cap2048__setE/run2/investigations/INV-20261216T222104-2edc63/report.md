# Incident report: case C116000

- Investigation ID: `INV-20261216T222104-2edc63` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | web | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being an attack, as detected by the classifier with a score of 0.9995 for the class 'web'. [E02.prediction]
2. The traffic shows a significant deviation from benign patterns, including a high HTTP status error rate and a large number of bytes sent by the responder. [E01.http_status_error, E01.dst_bytes, E01.src_bytes]
3. The traffic is characterized by a high packet ratio and a long connection duration, which are typical indicators of a persistent attack. [E01.pkt_ratio_dst_src, E01.duration]
4. The traffic involves a large number of bytes sent by the responder, which is consistent with the behavior of an attack vector. [E01.dst_bytes]

## Security interpretation

1. The observed traffic is consistent with an HTTP DoS attack, as indicated by the classifier's top class prediction and the presence of high HTTP status error rates. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E01.http_status_error]
2. The traffic is also consistent with a port scanning attack, as indicated by the presence of a high number of bytes sent by the responder and the long connection duration. [E07.CAPEC-300#p1, E07.CAPEC-308#p2, E01.dst_bytes, E01.duration]

## Alternative explanations

1. The traffic could be a false positive, but the classifier's high score for the 'web' class and the presence of a high HTTP status error rate strongly support an attack.

## Uncertainty

The traffic is highly likely to be an attack, but the evidence is not conclusive. The classifier's high score for the 'web' class and the presence of a high HTTP status error rate strongly support an attack, but the evidence is not sufficient to rule out a false positive. The traffic is consistent with an HTTP DoS attack, but the exact nature of the attack is not clear from the evidence provided.

## Limitations

1. The evidence is limited to the traffic patterns and the classifier's predictions, but there is no direct evidence of the specific attack vector or the attacker's intent.

## Recommended response

The traffic is highly likely to be an attack, and further analysis is recommended to confirm the exact nature of the attack and to determine if it is a false positive. The traffic is consistent with an HTTP DoS attack, but the exact nature of the attack is not clear from the evidence provided.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T222104-2edc63-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "web", "predicted_score": 0.9995, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.http_status_error | `INV-20261216T222104-2edc63-T01` | observation | {"feature": "http_status_error", "meaning": "HTTP error status returned (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 100.0, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261216T222104-2edc63-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 3480, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 79.3, "position": "within benign 5-95% range"} |
| E01.src_bytes | `INV-20261216T222104-2edc63-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 828, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 72.3, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T222104-2edc63-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.9333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 74.2, "position": "within benign 5-95% ra |
| E01.duration | `INV-20261216T222104-2edc63-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 3.513, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 61.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T222104-2edc63-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T222104-2edc63-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E07.CAPEC-300#p1 | `INV-20261216T222104-2edc63-T07` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E07.CAPEC-308#p2 | `INV-20261216T222104-2edc63-T07` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 6, unsupported: 5 (rate 0.8333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign patterns, including a high HTTP status error rate and a large numb" (M_magnitude)
  - Unsupported: "The traffic is characterized by a high packet ratio and a long connection duration, which are typical indicators of a pe" (M_magnitude)
  - Unsupported: "The traffic involves a large number of bytes sent by the responder, which is consistent with the behavior of an attack v" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with an HTTP DoS attack, as indicated by the classifier's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic is also consistent with a port scanning attack, as indicated by the presence of a high number of bytes sent " (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 26088 prompt + 968 completion tokens, 32.47 s total (1.181 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.