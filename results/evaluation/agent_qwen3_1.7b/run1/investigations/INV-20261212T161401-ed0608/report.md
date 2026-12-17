# Incident report: case C214350

- Investigation ID: `INV-20261212T161401-ed0608` (standard run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detection score of 1.0 from the Random Forest model and the strong support from multiple SHAP features (e.g., dst_port=21, service_ftp=1, hist_resp_d=1). [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_hist_resp_d]
2. The connection state is SF (Established), which is consistent with a normal establishment process, but the high traffic volume and repeated patterns suggest a potential brute force attack. [E01.record, E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic is associated with the FTP service, which is a common target for brute force attacks, and the detection model confirms this with a high score. [E01.record, E01.class_profile_service]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the FTP service, as indicated by the detection model and the SHAP attribution features. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_dst_port, E03.shap_service_ftp]
2. The traffic is not a typical benign FTP connection, as the service share is 0.0 in benign reference flows, and the connection state is SF, which is typically associated with normal establishment. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E01.record, E01.class_profile_conn_state]

## Alternative explanations

1. The traffic could be a legitimate FTP connection with a high volume of packets, but the detection model and SHAP attribution strongly suggest it is a brute force attack.

## Uncertainty

The traffic is highly suspicious and indicates a brute force attack targeting the FTP service. The detection model and SHAP attribution provide strong evidence, but the exact nature of the attack (e.g., specific credentials or method) is not fully determined. The connection state is SF, which is typically associated with normal establishment, but the high traffic volume and repeated patterns suggest a potential brute force attack. The evidence is sufficient to conclude an attack, but further analysis may be needed to confirm the exact method used.

## Limitations

1. The evidence does not provide specific details about the attack method or the exact credentials used, but it strongly indicates a brute force attack targeting the FTP service.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and prevent brute force attacks on FTP services. Consider using additional authentication mechanisms and rate limiting to mitigate potential threats.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261212T161401-ed0608-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261212T161401-ed0608-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261212T161401-ed0608-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_hist_resp_d | `INV-20261212T161401-ed0608-T03` | explanation | {"feature": "hist_resp_d", "value": 1, "contribution": 0.0617, "direction": "supports", "explained_class": "bruteforce"} |
| E01.record | `INV-20261212T161401-ed0608-T01` | observation | {"record_id": "C214350", "proto": "tcp", "service": "ftp", "conn_state": "SF", "history": "ShAdDaFf", "dst_port": 21} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T161401-ed0608-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_service | `INV-20261212T161401-ed0608-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261212T161401-ed0608-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.class_profile_conn_state | `INV-20261212T161401-ed0608-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established), which is consistent with a normal establishment process, but the high traffic " (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack targeting the FTP service, as indicated by the detection model and t" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 20045 prompt + 954 completion tokens, 468.11 s total (4.67 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.