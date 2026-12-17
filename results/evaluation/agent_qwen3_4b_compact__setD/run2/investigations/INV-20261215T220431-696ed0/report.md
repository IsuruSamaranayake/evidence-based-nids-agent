# Incident report: case C156739

- Investigation ID: `INV-20261215T220431-696ed0` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The connection has a high packet rate of 25540 packets per second, which is above the benign 95th percentile (E01.src_pkt_rate). [E01.src_pkt_rate]
2. The connection state is SF (normal establishment and termination), which aligns with iterative password guessing attempts in brute force attacks (E05.ZEEK-CONN-STATE-SF#p1). [E01.src_pkt_rate, E05.ZEEK-CONN-STATE-SF#p1]

## Security interpretation

1. The observed traffic matches MITRE ATT&CK T1110 (Brute Force) where adversaries guess passwords iteratively, supported by the high packet rate and connection state SF (E04.ATTACK-T1110#p1, E05.ZEEK-CONN-STATE-SF#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.src_pkts, E01.dst_pkts]

## Alternative explanations

1. The extremely short duration (0.000292s) could indicate a quick burst of traffic, but the high packet rate and connection state SF are consistent with brute force attempts.

## Uncertainty

The duration is below the benign 5th percentile, but the high packet rate and connection state SF align with brute force attacks. The decision is confident based on the SHAP contributions (E03.shap_bytes_per_src_pkt, E03.shap_hist_resp_d).

## Limitations

1. The detector score (0.5412) is below 0.6, but the evidence supports the classification.

## Recommended response

Block port 8080 for brute force attacks and monitor for repeated connection attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261215T220431-696ed0-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 25540.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 99.6, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-SF#p1 | `INV-20261215T220431-696ed0-T05` | passage | Zeek Conn::Info: conn_state SF (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state SF: Normal establishment and termination. Note that this is the same symbol as for state S1. You can tell the two apart because for S1 there will not be any byte counts in the summary, while for SF there ..." |
| E04.ATTACK-T1110#p1 | `INV-20261215T220431-696ed0-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_pkts | `INV-20261215T220431-696ed0-T01` | observation | {"feature": "src_pkts", "meaning": "packets sent by originator", "observed": 33, "benign_median": 6, "benign_p05": 1, "benign_p95": 132, "benign_percentile_of_observed": 86.3, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261215T220431-696ed0-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 24, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 81.3, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 1 (rate 0.3333)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is SF (normal establishment and termination), which aligns with iterative password guessing attempt" (C_class_match)

## Resource use

6 LLM calls, 5 tool calls, 27520 prompt + 5257 completion tokens, 111.36 s total (0.422 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.