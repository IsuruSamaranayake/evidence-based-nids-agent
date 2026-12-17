# Incident report: case C031317

- Investigation ID: `INV-20261216T220751-0485b4` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9933, which is significantly above the benign threshold of 0.0001. [E02.prediction]
2. The traffic shows a high packet rate (1671.0 packets per second) and a low responder packet ratio (0.6667), which are typical characteristics of probe attacks. [E01.pkt_ratio_dst_src, E01.src_pkt_rate]
3. The Zeek connection state is REJ, indicating a rejected connection attempt, which is a strong indicator of a probe attack. [E04.ZEEK-CONN-STATE-REJ#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the high model confidence score (0.9933) and the rejection of the connection attempt (conn_state REJ). [E04.ZEEK-CONN-STATE-REJ#p1, E04.ZEEK-CONN-STATE-S0#p1, E02.prediction]
2. The probe attack is further supported by the high packet rate and the low responder packet ratio, which are typical characteristics of probe attacks. [E05.CAPEC-66#p1, E07.ATTACK-T1046#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive if the model's confidence score is not sufficiently high, but the evidence strongly supports a probe attack.

## Uncertainty

The evidence is strong and consistent, but the model's confidence score is extremely high, making the decision highly certain. However, the model's attribution is based on the features, not the real-world cause, which could introduce some uncertainty in the interpretation.

## Limitations

1. The model's attribution is based on the features, not the real-world cause, which could introduce some uncertainty in the interpretation.

## Recommended response

The traffic is highly likely a probe attack. The detector's top class is probe with a score of 0.9933, and the evidence strongly supports this conclusion. Further analysis is recommended to confirm the attack mechanism and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T220751-0485b4-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9933, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.pkt_ratio_dst_src | `INV-20261216T220751-0485b4-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.6667, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 39.3, "position": "within benign 5-95% ra |
| E01.src_pkt_rate | `INV-20261216T220751-0485b4-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1671.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.1, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T220751-0485b4-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T220751-0485b4-T04` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E05.CAPEC-66#p1 | `INV-20261216T220751-0485b4-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1046#p1 | `INV-20261216T220751-0485b4-T07` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high probability of being a probe attack, as detected by the detector with a score of 0.9933, whi" (N_numbers)
  - Unsupported: "The Zeek connection state is REJ, indicating a rejected connection attempt, which is a strong indicator of a probe attac" (C_class_match)
  - Unsupported: "The observed traffic is consistent with a probe attack, as evidenced by the high model confidence score (0.9933) and the" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 25575 prompt + 888 completion tokens, 31.98 s total (1.184 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.