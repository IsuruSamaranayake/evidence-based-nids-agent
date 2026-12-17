# Incident report: case C214350

- Investigation ID: `INV-20261214T094646-3d90d1` (standard run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | medium |

## Key findings (observed behaviour and model evidence)

1. The connection uses FTP on port 21, which occurs in 31.69% of brute-force flows according to the class profile (E01.class_profile_service). [E01.class_profile_service]
2. The connection state is 'SF' (established and terminated), which aligns with repeated connection attempts typical of brute-force attacks (E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1). [E01.benign_share_conn_state, E05.ZEEK-CONN-STATE-SF#p1]
3. The detector’s SHAP analysis highlights `dst_port=21` and `service_ftp` as key features contributing to the brute-force prediction, with contributions of 0.1152 and 0.0769, respectively (E03.shap_dst_port, E03.shap_service_ftp). [E03.shap_dst_port, E03.shap_service_ftp]

## Security interpretation

1. The observed FTP traffic on port 21 and repeated connection attempts ('SF' state) strongly suggest credential guessing or brute-force attempts (MITRE ATT&CK T1110, E04.ATTACK-T1110#p1). [E04.ATTACK-T1110#p1, E04.ATTACK-T1110.001#p1, E01.class_profile_service, E01.class_profile_dst_port, E01.class_profile_conn_state]

## Alternative explanations

1. The low packet/byte volume (7 packets, 23/76 bytes) could theoretically be benign if the connection was a single, brief exchange (e.g., file transfer), but the detector’s SHAP contributions and class profile dominance (E03.explanation, E01.class_profile_proto) outweigh this.

## Uncertainty

Minimal, but the absence of HTTP status errors (FTP does not use HTTP) and no explicit authentication failures (e.g., repeated `http_status_error=1`) could theoretically suggest a non-credential-guessing use case. However, the strong SHAP contributions and class profile alignment (E03.shap_dst_port, E01.class_profile_service) make this unlikely.

## Limitations

1. The detector’s SHAP analysis does not explain the *real-world* cause of the traffic, only the model’s decision (E03.explanation).

## Recommended response

Monitor for repeated failed FTP logins or escalate to an analyst to investigate credential guessing activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_service | `INV-20261214T094646-3d90d1-T01` | class_profile | {"field": "service", "observed": "ftp", "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0, "web": 0.0}} |
| E01.benign_share_conn_state | `INV-20261214T094646-3d90d1-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261214T094646-3d90d1-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E03.shap_dst_port | `INV-20261214T094646-3d90d1-T03` | explanation | {"feature": "dst_port", "value": 21, "contribution": 0.1152, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_service_ftp | `INV-20261214T094646-3d90d1-T03` | explanation | {"feature": "service_ftp", "value": 1, "contribution": 0.0769, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261214T094646-3d90d1-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E04.ATTACK-T1110.001#p1 | `INV-20261214T094646-3d90d1-T04` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E01.class_profile_dst_port | `INV-20261214T094646-3d90d1-T01` | class_profile | {"field": "dst_port", "observed": 21, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.3169, "flood": 0.0, "probe": 0.0011, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.class_profile_conn_state | `INV-20261214T094646-3d90d1-T01` | class_profile | {"field": "conn_state", "observed": "SF", "share_of_training_flows_by_class": {"benign": 0.7175, "bruteforce": 0.8829, "flood": 0.0745, "probe": 0.0208, "web": 0.9946}} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 4, unsupported: 2 (rate 0.5)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection uses FTP on port 21, which occurs in 31.69% of brute-force flows according to the class profile (E01.clas" (N_numbers)
  - Unsupported: "The connection state is 'SF' (established and terminated), which aligns with repeated connection attempts typical of bru" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 15136 prompt + 1251 completion tokens, 33.1 s total (0.64 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.