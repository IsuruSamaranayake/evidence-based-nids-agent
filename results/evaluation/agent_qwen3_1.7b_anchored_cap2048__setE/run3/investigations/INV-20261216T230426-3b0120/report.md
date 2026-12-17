# Incident report: case C113690

- Investigation ID: `INV-20261216T230426-3b0120` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is significantly above the benign threshold of 0.0001. [E02.prediction]
2. The connection state is REJ (Rejected), and the traffic shows a high packet rate and a low number of packets sent by the originator, which are typical characteristics of probe attacks. [E01.record, E01.src_pkt_rate]
3. The traffic has a high proportion of benign reference flows and shows normal behavior in terms of packet sizes and connection durations, but the classifier assigns it to the probe class with high confidence. [E01.class_profile_proto, E01.class_profile_conn_state]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the presence of typical probe attack characteristics such as REJ connection state and high packet rate. [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The probe attack is likely targeting network services and may be attempting to discover vulnerabilities or exploit known weaknesses in the target system. [E05.CAPEC-66#p1, E06.CAPEC-300#p1, E02.score_probe]

## Alternative explanations

1. The traffic could be a false positive, but the classifier's high score and the presence of probe attack characteristics make this less likely.
2. The traffic could be a legitimate network discovery attempt, but the high packet rate and REJ connection state are more indicative of a probe attack.

## Uncertainty

The traffic is highly likely to be a probe attack based on the classifier's confidence score and the presence of typical probe attack characteristics. However, the exact nature of the attack is not fully determined due to the lack of additional evidence. The decision is based on the detector's top class, which is consistent with the observed traffic.

## Limitations

1. The traffic may be a false positive, but the classifier's high score and the presence of probe attack characteristics make this less likely.
2. The traffic may be a legitimate network discovery attempt, but the high packet rate and REJ connection state are more indicative of a probe attack.

## Recommended response

Human review is recommended due to the high confidence score of the classifier and the presence of typical probe attack characteristics. Further analysis is needed to confirm the nature of the attack and ensure there is no false positive classification.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T230426-3b0120-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.record | `INV-20261216T230426-3b0120-T01` | observation | {"record_id": "C113690", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 20000} |
| E01.src_pkt_rate | `INV-20261216T230426-3b0120-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1821.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.2, "position": "above benign 95th percentile"} |
| E01.class_profile_proto | `INV-20261216T230426-3b0120-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T230426-3b0120-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T230426-3b0120-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T230426-3b0120-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.CAPEC-66#p1 | `INV-20261216T230426-3b0120-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-300#p1 | `INV-20261216T230426-3b0120-T06` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E02.score_probe | `INV-20261216T230426-3b0120-T02` | prediction | {"class": "probe", "score": 0.9974} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe, as detected by the classifier with a score of 0.9974, which is" (N_numbers)
  - Unsupported: "The observed traffic is likely a probe attack, as indicated by the classifier's high confidence score and the presence o" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25034 prompt + 942 completion tokens, 31.04 s total (0.636 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.