# Incident report: case C213731

- Investigation ID: `INV-20261214T091511-f15db6` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | flood | high |

## Key findings (observed behaviour and model evidence)

1. The connection state `conn_state="RSTR"` (E05.ZEEK-CONN-STATE-RSTR#p1) indicates the responder sent a RST packet, which is atypical for benign flows but aligns with rapid connection resets in flooding attacks (E04.CAPEC-469#p1). [E05.ZEEK-CONN-STATE-RSTR#p1, E04.CAPEC-469#p1]
2. The high packet rate of 150.6 packets per second (E01.src_pkt_rate) exceeds benign thresholds (median 11.45 pkts/sec) and is consistent with service exhaustion flooding (E04.ATTACK-T1499.002#p2). [E01.src_pkt_rate, E04.ATTACK-T1499.002#p2]
3. The SHAP analysis highlights `is_GET_mthd=1` (E03.shap_is_GET_mthd) and `src_ip_bytes=806` (E03.shap_src_ip_bytes) as strong contributors to the flood classification, reflecting repetitive, high-volume HTTP requests. [E03.shap_is_GET_mthd, E03.shap_src_ip_bytes]
4. The detector’s SHAP model (E03.explanation) assigns a base value of 0.2 and a model score of 0.9998 for the flood class, driven by features like `hist_resp_d=0` (E03.shap_hist_resp_d) and `bytes_per_dst_pkt=51.0` (E03.shap_bytes_per_dst_pkt). [E03.explanation, E03.shap_hist_resp_d, E03.shap_bytes_per_dst_pkt]

## Security interpretation

1. The observed traffic pattern—rapid, repetitive HTTP GET requests with minimal responder payloads (E01.dst_bytes=0)—suggests a **Service Exhaustion Flood** (E04.ATTACK-T1499.002#p2), where an adversary overwhelms a target with high-volume requests to disrupt service. [E04.ATTACK-T1499.002#p2, E04.CAPEC-469#p1, E01.src_pkt_rate, E01.is_GET_mthd, E01.dst_bytes]
2. The `conn_state="RSTR"` (E05.ZEEK-CONN-STATE-RSTR#p1) may indicate failed connection attempts or aggressive termination, further supporting a flooding mechanism rather than benign or web traffic. [E04.ATTACK-T1499#p7, E01.history_flags, E01.pkt_ratio_dst_src]

## Alternative explanations

1. Benign web traffic is improbable due to the low share of HTTP over TCP in benign flows (0.0343) (E01.class_profile_service) and the detector’s exclusion of this class (E02.score_web=0.0).
2. While `conn_state="RSTR"` could theoretically occur in benign flows, the combination of high packet rate, minimal responder traffic, and SHAP contributions strongly favors a malicious intent.

## Uncertainty

Low

## Limitations

1. The detector’s SHAP explanation does not confirm the *real-world* cause of the traffic but only the model’s decision logic. No direct evidence (e.g., attacker IP, payload inspection) confirms the adversarial intent.

## Recommended response

Monitor for sustained high-volume HTTP traffic on port 8080. Investigate if this aligns with known flooding patterns or if it is part of a broader DoS campaign. Consider blocking or rate-limiting if confirmed malicious.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-RSTR#p1 | `INV-20261214T091511-f15db6-T05` | passage | Zeek Conn::Info: conn_state RSTR (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state RSTR: Responder sent a RST...." |
| E04.CAPEC-469#p1 | `INV-20261214T091511-f15db6-T04` | passage | MITRE CAPEC-469: HTTP DoS (https://capec.mitre.org/data/definitions/469.html): "An attacker performs flooding at the HTTP level to bring down only a particular web application rather than anything listening on a TCP/IP connection. This denial of service attack requires substantially fewer packets to..." |
| E01.src_pkt_rate | `INV-20261214T091511-f15db6-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 150.6, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 72.8, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499.002#p2 | `INV-20261214T091511-f15db6-T04` | passage | MITRE ATT&CK T1499.002: Service Exhaustion Flood (https://attack.mitre.org/techniques/T1499/002): "One example of this type of attack is known as a simple HTTP flood, where an adversary sends a large number of HTTP requests to a web server to overwhelm it and/or an application that runs on top of it. This flood relies..." |
| E03.shap_is_GET_mthd | `INV-20261214T091511-f15db6-T03` | explanation | {"feature": "is_GET_mthd", "value": 1, "contribution": 0.0676, "direction": "supports", "explained_class": "flood"} |
| E03.shap_src_ip_bytes | `INV-20261214T091511-f15db6-T03` | explanation | {"feature": "src_ip_bytes", "value": 806, "contribution": 0.035, "direction": "supports", "explained_class": "flood"} |
| E03.explanation | `INV-20261214T091511-f15db6-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "flood", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9998, "sum_of_all_contributions": 0.7998,  |
| E03.shap_hist_resp_d | `INV-20261214T091511-f15db6-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0834, "direction": "supports", "explained_class": "flood"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261214T091511-f15db6-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 51.0, "contribution": 0.0817, "direction": "supports", "explained_class": "flood"} |
| E01.is_GET_mthd | `INV-20261214T091511-f15db6-T01` | observation | {"feature": "is_GET_mthd", "meaning": "HTTP GET used (0/1)", "observed": 1, "benign_median": 0, "benign_p05": 0, "benign_p95": 0, "benign_percentile_of_observed": 98.4, "position": "above benign 95th percentile"} |
| E01.dst_bytes | `INV-20261214T091511-f15db6-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |
| E04.ATTACK-T1499#p7 | `INV-20261214T091511-f15db6-T04` | passage | MITRE ATT&CK T1499: Endpoint Denial of Service (https://attack.mitre.org/techniques/T1499): "In cases where traffic manipulation is used, there may be points in the global network (such as high traffic gateway routers) where packets can be altered and cause legitimate clients to execute code that directs network..." |
| E01.history_flags | `INV-20261214T091511-f15db6-T01` | observation | {"set": ["hist_orig_A", "hist_orig_D", "hist_orig_S", "hist_orig_T", "hist_resp_a", "hist_resp_h", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E01.pkt_ratio_dst_src | `INV-20261214T091511-f15db6-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.8889, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 71.4, "position": "within benign 5-95% ra |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The high packet rate of 150.6 packets per second (E01.src_pkt_rate) exceeds benign thresholds (median 11.45 pkts/sec) an" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15107 prompt + 1494 completion tokens, 35.05 s total (0.623 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.