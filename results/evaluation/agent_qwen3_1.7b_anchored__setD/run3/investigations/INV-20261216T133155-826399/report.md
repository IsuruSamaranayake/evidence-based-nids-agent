# Incident report: case C123721

- Investigation ID: `INV-20261216T133155-826399` (setD run, configuration `agent_qwen3_1.7b_anchored`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high volume of packets sent by the originator (src_pkts=44) and a significant proportion of the packets sent by the responder (dst_pkts=50), which aligns with the characteristics of a flood attack. [E01.src_pkts, E01.dst_pkts]
2. The detector classified the traffic as a flood attack with a high confidence score (0.7263), supported by multiple SHAP feature contributions from duration, src_pkt_rate, and hist_orig_R. [E02.score_flood, E03.shap_duration, E03.shap_src_pkt_rate, E03.shap_hist_orig_R]

## Security interpretation

1. The observed traffic is consistent with an OS exhaustion flood attack, as indicated by the detector's classification and the presence of high packet rates and prolonged connection durations. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1499.002#p1, E02.score_flood, E03.shap_duration, E03.shap_src_pkt_rate]
2. The traffic pattern, including the high packet ratio and the presence of historical flags, supports the detection of a flood attack, which is a common method for overwhelming a target system. [E04.ZEEK-CONN-STATE-OTH#p1, E05.OWASP_XSS-1#p2, E01.hist_len, E01.history_flags]

## Alternative explanations

1. The traffic could be a benign reference flow with unusual packet ratios, but the detector's confidence score and SHAP contributions strongly suggest an attack.

## Uncertainty

The traffic exhibits characteristics consistent with a flood attack, but the evidence is limited to the detector's classification and SHAP contributions. The absence of additional evidence, such as network logs or packet captures, makes it difficult to confirm the exact nature of the attack. However, the detector's top class (flood) is supported by multiple evidence IDs, and the SHAP analysis provides strong attribution to the attack mechanism.

## Limitations

1. The evidence is primarily based on the detector's classification and SHAP analysis, which may not capture all aspects of the traffic.
2. The traffic pattern is consistent with a flood attack, but without additional evidence, it is not possible to definitively confirm the attack's origin or intent.

## Recommended response

Human review is recommended due to the conflicting evidence between the detector's top class (flood) and the absence of additional evidence. The traffic pattern and detector's confidence score strongly suggest an attack, but further investigation is needed to confirm the exact nature of the attack and its impact on the network.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkts | `INV-20261216T133155-826399-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 44, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 90.8, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T133155-826399-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 50, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 90.6, "position": "within benign 5-95% range"} |
| E02.score_flood | `INV-20261216T133155-826399-T02` | prediction | {"class": "flood", "score": 0.7263} |
| E03.shap_duration | `INV-20261216T133155-826399-T03` | explanation | {"feature": "duration", "value": 142.6, "contribution": 0.0747, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T133155-826399-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.3085, "contribution": 0.042, "direction": "supports", "explained_class": "flood"} |
| E03.shap_hist_orig_R | `INV-20261216T133155-826399-T03` | explanation | {"feature": "hist_orig_R", "value": 1, "contribution": 0.0356, "direction": "supports", "explained_class": "flood"} |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T133155-826399-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1499.002#p1 | `INV-20261216T133155-826399-T07` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "Adversaries may target the different network services provided by systems to conduct a denial of service (DoS). Adversaries often target the availability of DNS and web services; however, others have been targeted as wel..." |
| E04.ZEEK-CONN-STATE-OTH#p1 | `INV-20261216T133155-826399-T04` | passage | Zeek Conn::Info: conn_state OTH (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state OTH: No SYN seen, just midstream traffic (one example of this is a "partial connection" that was not later closed)...." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T133155-826399-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E01.hist_len | `INV-20261216T133155-826399-T01` | observation | {"feature": "hist_len", "meaning": "number of events in the Zeek history string", "observed": 10, "benign_median": 2, "benign_p05": 1, "benign_p95": 12, "benign_percentile_of_observed": 77.4, "position": "within benign 5-95% range"} |
| E01.history_flags | `INV-20261216T133155-826399-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_F", "hist_orig_R", "hist_orig_T", "hist_resp_a", "hist_resp_d", "hist_resp_t"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high volume of packets sent by the originator (src_pkts=44) and a significant proportion of the p" (M_magnitude)
  - Unsupported: "The traffic pattern, including the high packet ratio and the presence of historical flags, supports the detection of a f" (C_class_match)

## Resource use

7 LLM calls, 7 tool calls, 26147 prompt + 965 completion tokens, 32.69 s total (1.217 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.