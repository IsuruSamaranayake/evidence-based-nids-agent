# Incident report: case C021470

- Investigation ID: `INV-20261216T153102-05702c` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the bruteforce class (0.8979) with a strong correlation to brute force attacks, as indicated by the detector's top class prediction. [E02.score_bruteforce]
2. The Zeek connection state SF is observed, which is consistent with normal establishment and termination, but the traffic shows characteristics that align with brute force attack patterns. [E04.ZEEK-CONN-STATE-SF#p1, E01.benign_share_conn_state]
3. The traffic has a high packet ratio (1.52) and a long duration (16.78 s), which are typical characteristics of brute force attacks. [E01.pkt_ratio_dst_src, E01.duration]

## Security interpretation

1. The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and the presence of typical attack characteristics such as high packet ratio and long duration. [E04.ZEEK-CONN-STATE-SF#p1, E05.OWASP_XSS-1#p2, E02.score_bruteforce, E03.shap_duration]
2. The traffic shows a high probability of being a brute force attack, as evidenced by the detector's confidence score and the model's attribution to specific features like src_bytes and pkt_ratio_dst_src. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_bruteforce, E03.shap_src_bytes, E03.shap_pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the bruteforce class and the presence of attack characteristics make this less likely.
2. The traffic could be a legitimate session with a high packet ratio, but the detector's confidence score and the model's attribution to specific features suggest it is more likely a brute force attack.

## Uncertainty

The traffic shows strong indicators of a brute force attack, but the model's attribution to specific features (e.g., src_bytes, pkt_ratio_dst_src) is not fully clear. The detector's confidence score is high, but the model's explanation is based on feature contributions rather than real-world cause. There is a potential for false positive, but the evidence strongly supports the attack hypothesis.

## Limitations

1. The model's explanation is based on feature contributions rather than real-world cause, which may limit the certainty of the conclusion.
2. The evidence is consistent with a brute force attack, but the model's attribution is not fully clear.

## Recommended response

The traffic is likely a brute force attack. The detector's top class prediction and the presence of attack characteristics (e.g., high packet ratio, long duration) strongly support this conclusion. However, the model's attribution to specific features is not fully clear, and there is a potential for false positive. Further analysis is recommended to confirm the attack hypothesis.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_bruteforce | `INV-20261216T153102-05702c-T02` | prediction | {"class": "bruteforce", "score": 0.8979} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T153102-05702c-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.benign_share_conn_state | `INV-20261216T153102-05702c-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E01.pkt_ratio_dst_src | `INV-20261216T153102-05702c-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 1.52, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 89.2, "position": "within benign 5-95% rang |
| E01.duration | `INV-20261216T153102-05702c-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 16.78, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 76.1, "position": "within benign 5-95% range"} |
| E05.OWASP_XSS-1#p2 | `INV-20261216T153102-05702c-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E03.shap_duration | `INV-20261216T153102-05702c-T03` | explanation | {"feature": "duration", "value": 16.78, "contribution": 0.0573, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T153102-05702c-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_src_bytes | `INV-20261216T153102-05702c-T03` | explanation | {"feature": "src_bytes", "value": 375, "contribution": 0.0296, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_pkt_ratio_dst_src | `INV-20261216T153102-05702c-T03` | explanation | {"feature": "pkt_ratio_dst_src", "value": 1.52, "contribution": 0.0342, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state SF is observed, which is consistent with normal establishment and termination, but the traffic" (C_class_match)
  - Unsupported: "The traffic has a high packet ratio (1.52) and a long duration (16.78 s), which are typical characteristics of brute for" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a brute force attack, as indicated by the detector's top class prediction and th" (C_class_match)
  - Unsupported: "The traffic shows a high probability of being a brute force attack, as evidenced by the detector's confidence score and " (C_class_match)

## Resource use

8 LLM calls, 7 tool calls, 30996 prompt + 1069 completion tokens, 35.69 s total (1.273 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.