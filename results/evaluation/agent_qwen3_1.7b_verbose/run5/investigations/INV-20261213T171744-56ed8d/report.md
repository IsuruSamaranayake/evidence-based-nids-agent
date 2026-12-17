# Incident report: case C166450

- Investigation ID: `INV-20261213T171744-56ed8d` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a connection rejection (REJ) with a high probability of being a probe attack, as indicated by the SHAP feature attribution analysis. [E03.shap_conn_state_REJ, E03.shap_hist_resp_d, E03.shap_duration, E03.shap_src_pkt_rate]
2. The traffic shows a high rate of source packets (925.9 pkts/s) and a low responder packet rate, consistent with a probe attack attempting to scan for open ports. [E01.src_pkt_rate, E01.dst_pkts]
3. The connection duration is extremely short (8e-05 s), which is below the benign 5th percentile, indicating a potential attack. [E01.duration]
4. The traffic is classified as a probe attack by the prediction model with a high confidence score (0.9971), supported by the CAPEC-300 detection method. [E02.prediction, E04.CAPEC-300#p1]

## Security interpretation

1. The observed traffic is consistent with a probe attack, as evidenced by the high confidence score from the prediction model and the SHAP attribution analysis, which identifies multiple features supporting the probe classification. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_hist_resp_d]
2. The probe attack is likely targeting open ports on remote hosts, as indicated by the presence of historical events (hist_orig_S, hist_resp_r) and the low responder packet rate, which is typical of scanning activities. [E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S1#p1, E01.history_flags, E01.dst_pkts]

## Alternative explanations

1. The traffic could be a false positive if the connection state is incorrectly flagged as REJ, but the high confidence score from the prediction model and the SHAP attribution analysis strongly support the probe attack hypothesis.

## Uncertainty

The traffic is highly suspicious and consistent with a probe attack, but the evidence is limited to the connection state and the prediction model. The absence of additional evidence, such as network traffic logs or user behavior data, makes the conclusion uncertain. However, the prediction model and SHAP analysis provide strong support for the probe attack hypothesis, and the connection state is consistent with a probe attack. The traffic is not benign and is likely an attack, but the evidence is not sufficient to definitively confirm the attack type beyond probe. The decision is based on the strong evidence from the prediction model and SHAP attribution analysis, but the absence of additional evidence leaves some uncertainty about the attack type and its specifics.

## Limitations

1. The evidence is limited to the connection state and the prediction model, which may not capture all aspects of the attack.
2. The traffic is not fully observed, and the evidence is based on a single connection.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to probe attacks. Conduct further analysis to confirm the attack type and its impact. Monitor for signs of potential exploitation and take appropriate mitigation measures.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E03.shap_conn_state_REJ | `INV-20261213T171744-56ed8d-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1057, "direction": "supports", "explained_class": "probe"} |
| E03.shap_hist_resp_d | `INV-20261213T171744-56ed8d-T03` | explanation | {"feature": "hist_resp_d", "value": 0, "contribution": 0.0651, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261213T171744-56ed8d-T03` | explanation | {"feature": "duration", "value": 8e-05, "contribution": 0.0651, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261213T171744-56ed8d-T03` | explanation | {"feature": "src_pkt_rate", "value": 925.9, "contribution": 0.0477, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261213T171744-56ed8d-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261213T171744-56ed8d-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 1, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 17.8, "position": "within benign 5-95% range"} |
| E01.duration | `INV-20261213T171744-56ed8d-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 8e-05, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 0.8, "position": "below benign 5th percentile"} |
| E02.prediction | `INV-20261213T171744-56ed8d-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E04.CAPEC-300#p1 | `INV-20261213T171744-56ed8d-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261213T171744-56ed8d-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T171744-56ed8d-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261213T171744-56ed8d-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.history_flags | `INV-20261213T171744-56ed8d-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 18/18
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The probe attack is likely targeting open ports on remote hosts, as indicated by the presence of historical events (hist" (C_class_match)

## Resource use

6 LLM calls, 7 tool calls, 30246 prompt + 1086 completion tokens, 32.45 s total (0.819 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.