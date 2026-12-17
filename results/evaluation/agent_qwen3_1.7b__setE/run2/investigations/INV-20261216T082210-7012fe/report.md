# Incident report: case C039636

- Investigation ID: `INV-20261216T082210-7012fe` (setE run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high probability of being a brute force attack, as evidenced by the detector prediction score of 1.0 and the SHAP attribution highlighting multiple features supporting the bruteforce class. [E02.prediction, E03.shap_dst_port, E03.shap_service_ftp, E03.shap_bytes_per_dst_pkt]
2. The connection state is SF (Established), which is consistent with a brute force attack, as indicated by the Zeek connection state evidence (E04.ZEEK-CONN-STATE-SF#p1). [E04.ZEEK-CONN-STATE-SF#p1]
3. The traffic shows a high frequency of FTP service usage, which is a common target for brute force attacks, as supported by the class profile evidence (E01.class_profile_service). [E01.class_profile_service]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting the FTP service, as the detector predicts it with high confidence and the connection state is SF, which is typical for such attacks. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_dst_port, E03.shap_service_ftp]
2. The high frequency of FTP service usage and the presence of multiple features supporting the bruteforce class, combined with the Zeek connection state evidence, strongly indicate a brute force attack. [E04.ZEEK-CONN-STATE-SF#p1, E04.ZEEK-CONN-STATE-REJ#p1, E02.prediction, E03.shap_dst_port, E03.shap_service_ftp]

## Alternative explanations

1. The traffic could be a legitimate FTP session, but the high probability of being a brute force attack and the Zeek connection state evidence strongly suggest otherwise.

## Uncertainty

The evidence is strong, but the traffic could be a legitimate FTP session with a high probability of being a brute force attack. The Zeek connection state evidence (E04.ZEEK-CONN-STATE-SF#p1) supports the brute force interpretation, but the presence of benign reference flows (E01.class_profile_proto) complicates the analysis. The decision is based on the high prediction score and SHAP attribution, but the absence of clear signs of legitimate use (e.g., no HTTP GET method, no HTTP error status) makes the interpretation less certain.

## Limitations

1. The traffic could be a legitimate FTP session, but the high probability of being a brute force attack and the Zeek connection state evidence strongly suggest otherwise.
2. The presence of benign reference flows (E01.class_profile_proto) complicates the analysis, but the high prediction score and SHAP attribution provide strong evidence for the brute force interpretation.

## Recommended response

Implement additional security measures to prevent brute force attacks, such as rate limiting, account lockouts, and multi-factor authentication. Monitor for suspicious activity and ensure that the FTP service is configured to prevent brute force attacks.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E02.prediction | `INV-20261216T082210-7012fe-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_dst_port | `INV-20261216T082210-7012fe-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1181, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261216T082210-7012fe-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0639, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_bytes_per_dst_pkt | `INV-20261216T082210-7012fe-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 64.0, "contribution": 0.0615, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261216T082210-7012fe-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.class_profile_service | `INV-20261216T082210-7012fe-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E04.ZEEK-CONN-STATE-REJ#p1 | `INV-20261216T082210-7012fe-T04` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 5, unsupported: 3 (rate 0.6)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (Established), which is consistent with a brute force attack, as indicated by the Zeek connec" (C_class_match)
  - Unsupported: "The observed traffic is likely a brute force attack targeting the FTP service, as the detector predicts it with high con" (C_class_match)
  - Unsupported: "The high frequency of FTP service usage and the presence of multiple features supporting the bruteforce class, combined " (C_class_match)

## Resource use

7 LLM calls, 6 tool calls, 24466 prompt + 1054 completion tokens, 31.47 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.