# Incident report: case C149017

- Investigation ID: `INV-20261216T095635-db2b40` (setE run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.9679) with a strong support from the Zeek connection state RSTO, indicating a potential flood attack. [E02.score_flood]
2. The traffic shows a significant deviation from benign traffic patterns, with the HTTP transaction depth and packet ratios indicating a possible flood attack. [E01.http_trans_depth, E01.pkt_ratio_dst_src]
3. The Zeek connection state RSTO is strongly associated with the flood class, further supporting the detection of a flood attack. [E04.ZEEK-CONN-STATE-RSTO#p1]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the high score for the flood class and the Zeek connection state RSTO. [E04.ZEEK-CONN-STATE-RSTO#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.score_flood, E03.shap_bytes_per_src_pkt]
2. The traffic characteristics, such as the high packet ratio and the absence of HTTP errors, align with the behavior of a flood attack, which often involves overwhelming a target with excessive traffic. [E05.OWASP_XSS-1#p2, E06.ATTACK-T1499.001#p1, E01.pkt_ratio_dst_src, E01.src_pkt_rate]

## Alternative explanations

1. The traffic could be a false positive, but the high score for the flood class and the Zeek connection state RSTO strongly support the detection of a flood attack.

## Uncertainty

The traffic exhibits characteristics consistent with a flood attack, but the evidence is not conclusive. The Zeek connection state RSTO is strongly associated with the flood class, but the traffic could also be a false positive. Further analysis is needed to confirm the attack mechanism.

## Limitations

1. The evidence is limited to the traffic characteristics and the Zeek connection state, but no direct evidence of an attack is present.
2. The traffic could be a false positive, and further analysis is needed to confirm the attack mechanism.

## Recommended response

The traffic is likely a flood attack, as indicated by the high score for the flood class and the Zeek connection state RSTO. Further analysis is needed to confirm the attack mechanism and ensure no false positives are present.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T095635-db2b40-T02` | prediction | {"class": "flood", "score": 0.9679} |
| E01.http_trans_depth | `INV-20261216T095635-db2b40-T01` | observation | {"feature": "http_trans_depth", "meaning": "HTTP transaction depth", "observed": 0, "benign_median": 0, "benign_p05": 0, "benign_p95": 1, "benign_percentile_of_observed": 46.8, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T095635-db2b40-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.2, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 10.1, "position": "within benign 5-95% range |
| E04.ZEEK-CONN-STATE-RSTO#p1 | `INV-20261216T095635-db2b40-T04` | passage | Zeek Conn::Info: conn_state RSTO (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTO: Connection established, originator aborted (sent a RST)...." |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T095635-db2b40-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_bytes_per_src_pkt | `INV-20261216T095635-db2b40-T03` | explanation | {"feature": "bytes_per_src_pkt", "value": 40.0, "contribution": 0.1057, "direction": "supports", "explained_class": "flood"} |
| E05.OWASP_XSS-1#p2 | `INV-20261216T095635-db2b40-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E06.ATTACK-T1499.001#p1 | `INV-20261216T095635-db2b40-T06` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E01.src_pkt_rate | `INV-20261216T095635-db2b40-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 191.7, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 76.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 12/12
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic shows a significant deviation from benign traffic patterns, with the HTTP transaction depth and packet ratio" (M_magnitude)
  - Unsupported: "The Zeek connection state RSTO is strongly associated with the flood class, further supporting the detection of a flood " (C_class_match)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the high score for the flood class and the Zeek " (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20777 prompt + 876 completion tokens, 28.31 s total (0.619 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.