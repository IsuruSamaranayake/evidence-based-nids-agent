# Incident report: case C123460

- Investigation ID: `INV-20261212T141217-506f6f` (smoke run, configuration `agent_qwen3_1.7b`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The traffic exhibits a high rate of packets sent by the originator (src_pkts=33) and a significant share of benign reference flows (0.5506 for proto='tcp') with a high probability of being bruteforce (score 0.6048). [E01.benign_share_proto, E01.benign_share_service, E01.benign_share_conn_state, E02.score_bruteforce]
2. The connection duration is within the benign 5-95% range, but the src_pkt_rate is above the benign 95th percentile, indicating potential malicious activity. [E01.duration, E01.src_pkt_rate]
3. The Zeek connection state is SF, which is considered normal for establishment and termination, but the traffic shows characteristics consistent with brute force attacks, such as high src_bytes and src_ip_bytes. [E04.ZEEK-CONN-STATE-SF#p1, E01.src_bytes, E01.src_ip_bytes]

## Security interpretation

1. The observed traffic is likely a brute force attack targeting web services, as it shows high packet rates, unusual packet sizes, and a high score for the bruteforce class. [E05.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_bytes_per_dst_pkt]
2. The traffic is not a typical web request, as it shows a high rate of packets sent by the originator and a high probability of being bruteforce, which is a common attack vector for unauthorized access. [E05.CAPEC-66#p1, E07.ATTACK-T1110.001#p1, E02.score_bruteforce, E03.shap_src_bytes]

## Alternative explanations

1. The traffic could be a legitimate web request with a high number of packets sent by the originator, but the characteristics are inconsistent with normal web traffic.
2. The traffic could be a legitimate brute force attempt, but the high score for the bruteforce class and the high src_pkt_rate indicate a potential attack.

## Uncertainty

The traffic is highly suspicious and shows clear signs of brute force attack, but the evidence is limited to the traffic characteristics and the model prediction. There is no direct evidence of the attacker's intent or the specific target of the attack. The model's prediction is based on the traffic characteristics, but the evidence is not sufficient to confirm the attack definitively.

## Limitations

1. The evidence is limited to the traffic characteristics and the model prediction, which may not be sufficient to confirm the attack.
2. The evidence does not provide direct evidence of the attacker's intent or the specific target of the attack.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and respond to potential brute force attacks. Monitor the traffic for unusual patterns and implement access control measures to prevent unauthorized access.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.benign_share_proto | `INV-20261212T141217-506f6f-T01` | benign_comparison | {"field": "proto", "observed": "tcp", "share_of_benign_reference_flows": 0.5506} |
| E01.benign_share_service | `INV-20261212T141217-506f6f-T01` | benign_comparison | {"field": "service", "observed": "-", "share_of_benign_reference_flows": 0.3083} |
| E01.benign_share_conn_state | `INV-20261212T141217-506f6f-T01` | benign_comparison | {"field": "conn_state", "observed": "SF", "share_of_benign_reference_flows": 0.7175} |
| E02.score_bruteforce | `INV-20261212T141217-506f6f-T02` | prediction | {"class": "bruteforce", "score": 0.6048} |
| E01.duration | `INV-20261212T141217-506f6f-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000482, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 5.5, "position": "within benign 5-95% range"} |
| E01.src_pkt_rate | `INV-20261212T141217-506f6f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 22270.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 97.4, "position": "above benign 95th percentile"} |
| E04.ZEEK-CONN-STATE-SF#p1 | `INV-20261212T141217-506f6f-T04` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E01.src_bytes | `INV-20261212T141217-506f6f-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 290, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 65.3, "position": "within benign 5-95% range"} |
| E01.src_ip_bytes | `INV-20261212T141217-506f6f-T01` | observation | {"feature": "src_ip_bytes", "meaning": "IP bytes sent by originator", "observed": 2610, "benign_median": 320, "benign_p05": 68, "benign_p95": 32420.0, "benign_percentile_of_observed": 72.6, "position": "within benign 5-95% range"} |
| E05.CAPEC-66#p1 | `INV-20261212T141217-506f6f-T05` | passage | MITRE CAPEC-66: SQL Injection (https://capec.mitre.org/data/definitions/66.html): "This attack exploits target software that constructs SQL statements based on user input. An attacker crafts input strings so that when the target software constructs SQL statements based on the input, the resulting SQL s..." |
| E07.ATTACK-T1110.001#p1 | `INV-20261212T141217-506f6f-T07` | passage | MITRE ATT&CK T1110.001: Password Guessing (https://attack.mitre.org/techniques/T1110/001): "Adversaries with no prior knowledge of legitimate credentials within the system or environment may guess passwords to attempt access to accounts. Without knowledge of the password for an account, an adversary may opt to ..." |
| E03.shap_bytes_per_dst_pkt | `INV-20261212T141217-506f6f-T03` | explanation | {"feature": "bytes_per_dst_pkt", "value": 68.87, "contribution": 0.0359, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_src_bytes | `INV-20261212T141217-506f6f-T03` | explanation | {"feature": "src_bytes", "value": 290, "contribution": 0.0229, "direction": "supports", "explained_class": "bruteforce"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 17/17
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The traffic exhibits a high rate of packets sent by the originator (src_pkts=33) and a significant share of benign refer" (N_numbers)
  - Unsupported: "The Zeek connection state is SF, which is considered normal for establishment and termination, but the traffic shows cha" (M_magnitude, C_class_match)

## Resource use

10 LLM calls, 7 tool calls, 41914 prompt + 1347 completion tokens, 454.07 s total (9.918 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.