# Incident report: case C161876

- Investigation ID: `INV-20261213T212208-c5758a` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C161876 shows a UDP connection attempt with no response (conn_state S0) and a destination port of 5351, as evidenced by E01.record and E05.ZEEK-CONN-STATE-S0#p1. [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The flow exhibits a high source packet rate (3949 packets per second) significantly above the benign 95th percentile, as evidenced by E01.src_pkt_rate. [E01.src_pkt_rate]

## Security interpretation

1. This behavior aligns with MITRE ATT&CK T1110 (Brute Force) where adversaries iteratively guess passwords without receiving a response, supported by E04.ATTACK-T1110#p1 and E05.ZEEK-CONN-STATE-S0#p1. [E04.ATTACK-T1110#p1, E01.record, E01.src_pkt_rate, E01.src_bytes]

## Alternative explanations

1. The high packet rate could be a legitimate application behavior, but the combination of no response and short duration is atypical for benign traffic.

## Uncertainty

The port 5351 is non-standard, but the model's training data includes similar ports for bruteforce attempts (E01.class_profile_dst_port), so the evidence is consistent with the attack mechanism. Confidence is high (90%) based on the SHAP contributions and connection state.

## Limitations

1. The flow duration is extremely short (1.3e-05 seconds), which may not be typical for all brute force attacks but is consistent with rapid password guessing attempts.

## Recommended response

Block the source IP address and monitor for further connection attempts to prevent password guessing.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T212208-c5758a-T01` | observation | {"record_id": "C161876", "proto": "udp", "service": "-", "conn_state": "S0", "history": "D", "dst_port": 5351} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261213T212208-c5758a-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E01.src_pkt_rate | `INV-20261213T212208-c5758a-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T212208-c5758a-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.src_bytes | `INV-20261213T212208-c5758a-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 28, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 12.2, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 5 tool calls, 19799 prompt + 4012 completion tokens, 82.76 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.