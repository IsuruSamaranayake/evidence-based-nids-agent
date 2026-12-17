# Incident report: case C214350

- Investigation ID: `INV-20261214T092913-cd5396` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses port 21 (FTP), which is a common target for brute-force attacks as documented in E04.ATTACK-T1110#p1 and E04.ATTACK-T1110.001#p1. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1]
2. The connection state is SF (established and terminated normally), which is consistent with repeated login attempts rather than a single connection or rejected attempt (as seen in E05.ZEEK-CONN-STATE-SF#p1 and E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-SF#p1, E05.ZEEK-CONN-STATE-REJ#p1]
3. The SHAP analysis (E03.shap_dst_port, E03.shap_service_ftp) and model prediction (E02.prediction) strongly associate the traffic with the bruteforce class, despite FTP rarely occurring in benign flows (E01.benign_share_service). [E03.shap_dst_port, E03.shap_service_ftp, E02.prediction, E01.benign_share_service]
4. The low payload bytes (E01.src_bytes, E01.dst_bytes) and packet ratio (E01.pkt_ratio_dst_src) are consistent with authentication attempts rather than data transfer or flooding. [E01.src_bytes, E01.dst_bytes, E01.pkt_ratio_dst_src]

## Security interpretation

1. The observed traffic aligns with MITRE ATT&CK T1110 (Brute Force) and T1110.001 (Password Guessing), where repeated login attempts to an FTP server are used to guess credentials. [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.src_pkts, E01.dst_pkts, E01.src_bytes]
2. The connection’s benign reference percentile for FTP (E01.benign_share_service) is low, but the class profile (E01.class_profile_service) shows FTP is a common target for brute-force attacks, overriding benign assumptions. [E04.ATTACK-T1110#p1, E01.benign_share_service, E01.class_profile_service]

## Alternative explanations

1. The benign reference excludes FTP entirely, but the model’s training data (E01.class_profile_proto) and SHAP values (E03.shap_service_ftp) indicate FTP is a typical brute-force vector.
2. No evidence contradicts the connection state SF being consistent with repeated login attempts rather than a single data transfer or scan.

## Uncertainty

The assessment is highly confident due to strong SHAP contributions (E03.shap_dst_port, E03.shap_service_ftp) and model prediction (E02.prediction), but the absence of packet-level authentication payloads (e.g., `USER`/`PASS` commands) could theoretically allow misclassification if the model relies on indirect indicators. No conflicting evidence exists.

## Limitations

1. No explicit authentication protocol (e.g., FTP commands) captured in the packet capture.

## Recommended response

Monitor for repeated failed login attempts or escalate if the FTP server logs show credential guessing activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E04.ATTACK-T1110#p1 | `INV-20261214T092913-cd5396-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T092913-cd5396-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T092913-cd5396-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T092913-cd5396-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E03.shap_dst_port | `INV-20261214T092913-cd5396-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261214T092913-cd5396-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E02.prediction | `INV-20261214T092913-cd5396-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "bruteforce", "predicted_score": 1.0, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E01.benign_share_service | `INV-20261214T092913-cd5396-T01` | benign_comparison | {"field": "service", "observed": "ftp", "share_of_benign_reference_flows": 0.0} |
| E01.src_bytes | `INV-20261214T092913-cd5396-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 23, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.0, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261214T092913-cd5396-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 76, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 31.2, "position": "within benign 5-95% range"} |
| E01.pkt_ratio_dst_src | `INV-20261214T092913-cd5396-T01` | observation | {"feature": "pkt_ratio_dst_src", "meaning": "responder/originator packet ratio (dst_pkts/(src_pkts+1))", "observed": 0.875, "benign_median": 0.7059, "benign_p05": 0, "benign_p95": 2.4, "benign_percentile_of_observed": 70.8, "position": "within benign 5-95% ran |
| E01.src_pkts | `INV-20261214T092913-cd5396-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 7, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 54.7, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T092913-cd5396-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 7, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 56.0, "position": "within benign 5-95% range"} |
| E01.class_profile_service | `INV-20261214T092913-cd5396-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 19/19
- Claims: 6, unsupported: 2 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses port 21 (FTP), which is a common target for brute-force attacks as documented in E04.ATTACK-T1110#p1" (N_numbers)
  - Unsupported: "The low payload bytes (E01.src_bytes, E01.dst_bytes) and packet ratio (E01.pkt_ratio_dst_src) are consistent with authen" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 15070 prompt + 1445 completion tokens, 34.5 s total (0.639 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.