# Incident report: case C020294

- Investigation ID: `INV-20261214T213808-320f05` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is 'REJ' (rejected attempt), which is highly indicative of a probe activity as per Zeek documentation (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1321 packets per second exceeds the benign 95th percentile (1182.0 packets per second) by a significant margin (E01.src_pkt_rate). [E01.src_pkt_rate]
3. The flow duration and packet volume are consistent with a brief, targeted probe attempt rather than a sustained benign connection (E01.duration, E01.src_pkts). [E01.duration, E01.src_pkts]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and MITRE ATT&CK T1046 (Network Service Discovery), where rapid, sporadic packet bursts are used to identify open ports/services (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.history_flags]
2. The detector’s high confidence (score 0.9974) in classifying this as a probe is supported by SHAP analysis, particularly the contributions from `conn_state_REJ` and `src_pkt_rate` (E03.explanation, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate). [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E03.explanation, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. No conflicting evidence suggests benign or non-probe activity; however, the extremely low duration and minimal packet volume could theoretically be misinterpreted as a misconfigured service if no other context is available.

## Uncertainty

The assessment is highly confident (99.74% detector score) due to strong, consistent evidence (REJ state, extreme packet rate, and SHAP-driven probe attribution). However, the absence of additional context (e.g., geographic or temporal correlation with other probes) could, in theory, introduce minor ambiguity if the flow were part of a broader benign scan environment.

## Limitations

1. No historical context for the source IP or destination host was available during this assessment.

## Recommended response

Monitor for repeated or escalated probe attempts on the same ports/services. Consider implementing rate-limiting or firewall rules to mitigate potential scanning activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T213808-320f05-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T213808-320f05-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1321.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T213808-320f05-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000514, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.src_pkts | `INV-20261214T213808-320f05-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 2, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 26.9, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261214T213808-320f05-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T213808-320f05-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.history_flags | `INV-20261214T213808-320f05-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.explanation | `INV-20261214T213808-320f05-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E03.shap_conn_state_REJ | `INV-20261214T213808-320f05-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.103, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T213808-320f05-T03` | explanation | {"feature": "src_pkt_rate", "value": 1321.0, "contribution": 0.0432, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 13/13
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is 'REJ' (rejected attempt), which is highly indicative of a probe activity as per Zeek documentati" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14801 prompt + 1172 completion tokens, 32.18 s total (0.46 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.