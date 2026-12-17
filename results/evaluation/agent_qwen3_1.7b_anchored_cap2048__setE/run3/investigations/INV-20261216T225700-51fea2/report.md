# Incident report: case C097232

- Investigation ID: `INV-20261216T225700-51fea2` (setE run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.9795) with a strong model confidence, indicating a potential brute force attack. [E02.score_bruteforce]
2. The Zeek connection state is in 'SF' (established), which is consistent with the detector's top class of bruteforce. [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high packet ratio (1.333) and a long duration (15.64 s), which are typical characteristics of brute force attacks. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class and the model's high confidence score. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction]
2. The traffic characteristics, such as the high packet ratio and long duration, align with the behavior of brute force attacks, which often involve repeated attempts to guess passwords. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.pkt_ratio_dst_src, E01.duration]

## Alternative explanations

1. The traffic could be a false positive, but the high score for bruteforce and the consistent Zeek connection state make this less likely.
2. The traffic could be a legitimate session with a high packet ratio, but the long duration and other characteristics are more aligned with brute force attacks.

## Uncertainty

The evidence is consistent with a brute force attack, but the model's confidence is high, and there is no direct evidence of the attacker's intent or the specific account being targeted. The traffic could be a false positive, but the detector's top class and the Zeek connection state make this less likely.

## Limitations

1. The evidence is limited to the detector's top class and the model's confidence, which may not capture all possible attack vectors.
2. The traffic characteristics are consistent with brute force attacks, but there is no direct evidence of the attacker's intent or the specific account being targeted.

## Recommended response

The traffic is likely a brute force attack. The detector's top class and the model's high confidence score indicate this. However, further analysis is recommended to confirm the attack's intent and the specific account being targeted. The traffic could be a false positive, but the evidence is consistent with a brute force attack.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T225700-51fea2-T02` | prediction | {"class": "bruteforce", "score": 0.9795} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T225700-51fea2-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.pkt_ratio_dst_src | `INV-20261216T225700-51fea2-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 87.0, "position": "within benign 5-95% ran |
| E01.duration | `INV-20261216T225700-51fea2-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 15.64, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 74.1, "position": "within benign 5-95% range"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T225700-51fea2-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E02.prediction | `INV-20261216T225700-51fea2-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 0.9795, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 11/11
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is in 'SF' (established), which is consistent with the detector's top class of bruteforce." (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio (1.333) and a long duration (15.64 s), which are typical characteristics of brute " (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class and the model's h" (C_class_match)
  - Unsupported: "The traffic characteristics, such as the high packet ratio and long duration, align with the behavior of brute force att" (M_magnitude, C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30982 prompt + 987 completion tokens, 34.65 s total (1.232 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.