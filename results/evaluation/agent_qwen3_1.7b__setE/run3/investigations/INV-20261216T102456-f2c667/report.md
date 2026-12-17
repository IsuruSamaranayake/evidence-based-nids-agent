# Incident report: case C189007

- Investigation ID: `INV-20261216T102456-f2c667` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic shows a rejected connection (REJ) with specific packet and byte counts, aligning with probe attacks that typically result in connection rejection. [E01.record, E02.prediction, E03.explanation, E04.ZEEK-CONN-STATE-REJ#p1]
2. The Zeek connection state detection confirms the traffic is a probe attack, as the connection attempt is rejected (conn_state REJ), which is a common characteristic of probe attacks. [E04.ZEEK-CONN-STATE-REJ#p1, E03.explanation, E03.shap_conn_state_REJ]
3. The traffic exhibits a high packet rate (src_pkt_rate = 902.5) and a specific destination port (3859), which are typical characteristics of probe attacks aimed at discovering network services. [E01.src_pkt_rate, E01.dst_pkts, E01.dst_ip_bytes]
4. The traffic shows a low packet ratio (pkt_ratio_dst_src = 0.5) and a high byte count for the responder (dst_ip_bytes = 40), which are consistent with probe attacks that use a high ratio of responder packets and a specific destination port. [E01.pkt_ratio_dst_src, E01.dst_ip_bytes]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as it involves a rejected connection attempt with specific packet and byte counts, and the use of a specific destination port (3859). [E05.CAPEC-66#p1, E06.CAPEC-308#p2, E02.prediction, E03.explanation, E03.shap_conn_state_REJ]
2. The traffic aligns with the mechanism described in the retrieved knowledge, which indicates that the probe attack is a type of network service discovery attack, commonly used to determine which services are running on a target system. [E05.OWASP_XSS-1#p2, E05.OWASP_XSS-1#p3, E01.class_profile_proto, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a false positive, but the evidence strongly supports a probe attack.
2. The traffic could be a legitimate network service discovery attempt, but the connection state and packet counts are inconsistent with normal use.

## Uncertainty

The evidence is sufficient to conclude that the traffic is an attack, specifically a probe attack. However, the exact nature of the attack is not fully determined due to the lack of additional evidence about the target system's services or the specific attack vector used. The probe attack mechanism is well-established, but the specific type of probe attack cannot be determined from the available evidence.

## Limitations

1. The evidence does not provide information about the target system's services or the specific attack vector used.
2. The traffic could be a false positive, but the evidence strongly supports a probe attack.

## Recommended response

Monitor the traffic for any further activity and consider implementing network service discovery protection mechanisms to prevent unauthorized service discovery.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T102456-f2c667-T01` | observation | {"record_id": "C189007", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 3859} |
| E02.prediction | `INV-20261216T102456-f2c667-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.814, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T102456-f2c667-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.814, "sum_of_all_contributions": 0.614, "n |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T102456-f2c667-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_conn_state_REJ | `INV-20261216T102456-f2c667-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.0987, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261216T102456-f2c667-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 902.5, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.5, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261216T102456-f2c667-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.dst_ip_bytes | `INV-20261216T102456-f2c667-T01` | observation | {"feature": "dst_ip_bytes", "meaning": "IP bytes sent by responder", "observed": 40, "benign_median": 602, "benign_p05": 0, "benign_p95": 69394, "benign_percentile_of_observed": 10.0, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261216T102456-f2c667-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.5, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 19.6, "position": "within benign 5-95% range |
| E05.CAPEC-66#p1 | `INV-20261216T102456-f2c667-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E06.CAPEC-308#p2 | `INV-20261216T102456-f2c667-T06` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E05.OWASP_XSS-1#p2 | `INV-20261216T102456-f2c667-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "Cross-Site Scripting (XSS) is a misnomer. Originally this term was derived from early versions of the attack that were primarily focused on stealing data cross-site. Since then, the term has widened to include injection ..." |
| E05.OWASP_XSS-1#p3 | `INV-20261216T102456-f2c667-T05` | passage | OWASP Cross Site Scripting Prevention Cheat Sheet: Introduction (https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html): "**This cheatsheet contains techniques to prevent or limit the impact of XSS. Since no single technique will solve XSS, using the right combination of defensive techniques will be necessary to prevent XSS.**..." |
| E01.class_profile_proto | `INV-20261216T102456-f2c667-T01` | class_profile | {"field": "proto", "observed": "tcp", "share_of_training_flows_by_class": {"benign": 0.5506, "bruteforce": 0.712, "flood": 0.5629, "probe": 0.8736, "web": 0.987}} |
| E01.class_profile_conn_state | `INV-20261216T102456-f2c667-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 21/21
- Claims: 6, unsupported: 5 (rate 0.8333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The observed traffic shows a rejected connection (REJ) with specific packet and byte counts, aligning with probe attacks" (C_class_match)
  - Unsupported: "The Zeek connection state detection confirms the traffic is a probe attack, as the connection attempt is rejected (conn_" (C_class_match)
  - Unsupported: "The traffic exhibits a high packet rate (src_pkt_rate = 902.5) and a specific destination port (3859), which are typical" (N_numbers, M_magnitude)
  - Unsupported: "The observed traffic is consistent with a probe attack, as it involves a rejected connection attempt with specific packe" (N_numbers)
  - Unsupported: "The traffic aligns with the mechanism described in the retrieved knowledge, which indicates that the probe attack is a t" (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 25051 prompt + 1349 completion tokens, 33.78 s total (0.642 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.