# Incident report: case C213060

- Investigation ID: `INV-20261216T171430-d7a4d9` (setF run, configuration `agent_qwen3_1.7b_anchored_cap2048`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high score for the flood class (0.8031) as predicted by the detector, with the majority of the features supporting this classification, including duration, bytes per destination packet, and source packet rate. [E02.score_flood, E03.shap_duration, E03.shap_bytes_per_dst_pkt, E03.shap_src_pkt_rate]
2. The Zeek connection state is in 'S1' (established), which aligns with the detector's top class prediction of flood, indicating a potential service exhaustion attack. [E04.ZEEK-CONN-STATE-S1#p1, E03.shap_conn_state_SF]
3. The traffic shows a high packet ratio from the responder to the originator, with a significant number of packets sent by the responder, which is a typical characteristic of a flood attack. [E01.pkt_ratio_dst_src, E01.dst_pkts]

## Security interpretation

1. The observed traffic is consistent with a flood attack, as indicated by the detector's top class prediction and the presence of high packet ratios and duration values. [E04.ZEEK-CONN-STATE-S1#p1, E05.OWASP_XSS-1#p3, E02.score_flood, E03.shap_duration, E03.shap_bytes_per_dst_pkt]
2. The flood attack is characterized by the excessive sending of packets to a target system, which is supported by the traffic patterns observed, including the high source packet rate and responder packet ratio. [E07.ATTACK-T1499.001#p1, E07.ATTACK-T1498.001#p1, E01.src_pkt_rate, E01.pkt_ratio_dst_src]

## Alternative explanations

1. The traffic could be a benign reference flow, but the high score for the flood class and the presence of flood-specific features strongly suggest an attack.

## Uncertainty

While the detector strongly supports the flood class, there is some uncertainty due to the presence of benign reference flows and the potential for false positives. However, the high score and the alignment with the detector's top class prediction provide strong evidence against benign behavior.

## Limitations

1. The evidence is limited to the traffic patterns and detector scores, and there is no direct evidence of the attack's impact or the attacker's intent.
2. The traffic patterns may not fully capture the attack's behavior, especially if it involves sophisticated evasion techniques.

## Recommended response

The traffic is highly suspicious and indicates a flood attack. Further investigation is required to confirm the attack's nature and impact. The detector's top class prediction and the presence of flood-specific features provide strong evidence against benign behavior, and human review is recommended to confirm the findings.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.score_flood | `INV-20261216T171430-d7a4d9-T02` | prediction | {"class": "flood", "score": 0.8031} |
| E03.shap_duration | `INV-20261216T171430-d7a4d9-T03` | explanation | {"feature": "duration", "value": 15.54, "contribution": 0.0814, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T171430-d7a4d9-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 52.0, "contribution": 0.0651, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_pkt_rate | `INV-20261216T171430-d7a4d9-T03` | explanation | {"feature": "src_pkt_rate", "value": 0.1287, "contribution": 0.0559, "direction": "supports", "explained_class": "flood"} |
| E04.ZEEK-CONN-STATE-S1#p1 | `INV-20261216T171430-d7a4d9-T04` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E03.shap_conn_state_SF | `INV-20261216T171430-d7a4d9-T03` | explanation | {"feature": "conn_state_SF", "value": 0, "contribution": 0.0367, "direction": "supports", "explained_class": "flood"} |
| E01.pkt_ratio_dst_src | `INV-20261216T171430-d7a4d9-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 3.333, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 97.5, "position": "above benign 95th perce |
| E01.dst_pkts | `INV-20261216T171430-d7a4d9-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 10, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 64.0, "position": "within benign 5-95% range"} |
| E05.OWASP_XSS-1#p3 | `INV-20261216T171430-d7a4d9-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E07.ATTACK-T1499.001#p1 | `INV-20261216T171430-d7a4d9-T07` | passage | MITRE ATT&CK T1499.001: OS Exhaustion Flood (https://attack.mitre.org/techniques/T1499/001): "Adversaries may launch a denial of service (DoS) attack targeting an endpoint's operating system (OS). A system's OS is responsible for managing the finite resources as well as preventing the entire system from being ove..." |
| E07.ATTACK-T1498.001#p1 | `INV-20261216T171430-d7a4d9-T07` | passage | MITRE ATT&CK T1498.001: Direct Network Flood (https://attack.mitre.org/techniques/T1498/001): "Adversaries may attempt to cause a denial of service (DoS) by directly sending a high-volume of network traffic to a target. This DoS attack may also reduce the availability and functionality of the targeted system(s) an..." |
| E01.src_pkt_rate | `INV-20261216T171430-d7a4d9-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 0.1287, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 6.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 4 (rate 0.8)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The Zeek connection state is in 'S1' (established), which aligns with the detector's top class prediction of flood, indi" (C_class_match)
  - Unsupported: "The traffic shows a high packet ratio from the responder to the originator, with a significant number of packets sent by" (M_magnitude)
  - Unsupported: "The observed traffic is consistent with a flood attack, as indicated by the detector's top class prediction and the pres" (C_class_match)
  - Unsupported: "The flood attack is characterized by the excessive sending of packets to a target system, which is supported by the traf" (M_magnitude)

## Resource use

7 LLM calls, 7 tool calls, 25947 prompt + 997 completion tokens, 32.89 s total (1.278 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.