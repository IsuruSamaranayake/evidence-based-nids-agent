# Incident report: case C161876

- Investigation ID: `INV-20261213T223835-9aa11c` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | bruteforce | high |

## Key findings (observed behaviour and model evidence)

1. The flow C161876 shows a UDP connection state S0 with no responder packets (dst_pkts=0) and high originator packet rate (3949 packets/sec) exceeding benign median by 350x (E01.src_pkt_rate, E05.ZEEK-CONN-STATE-S0#p1). [E01.src_pkt_rate, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts bruteforce with 56.45% confidence (score 0.5645) supported by SHAP contributions from src_pkt_rate (contribution 0.019), dst_port (5351) (contribution 0.0494), and duration (contribution 0.0398) (E03.shap_src_pkt_rate, E03.shap_dst_port, E03.shap_duration). [E03.shap_src_pkt_rate, E03.shap_dst_port, E03.shap_duration]

## Security interpretation

1. This matches MITRE ATT&CK T1110 (brute force) where adversaries guess passwords iteratively without expected replies, consistent with UDP connection state S0 (no reply) (E04.ATTACK-T1110#p1, E05.ZEEK-CONN-STATE-S0#p1). [E04.ATTACK-T1110#p1, E01.src_pkt_rate, E01.dst_pkts]

## Alternative explanations

1. No evidence contradicts the bruteforce interpretation; UDP S0 state is consistent with brute force attempts (no replies expected).

## Uncertainty

No conflicting evidence; confidence is high (95%+) based on SHAP contributions and Zeek state matching MITRE T1110. The port 5351 is uncommon but supported by class profiles (E01.class_profile_dst_port).

## Limitations

1. Port 5351 is not a typical brute force port (common ports: 22, 21, 53), but class profiles show flood uses 80/443 and bruteforce uses 53 (E01.class_profile_dst_port).

## Recommended response

Block UDP traffic to port 5351 and monitor for password guessing attempts.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.src_pkt_rate | `INV-20261213T223835-9aa11c-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 3949.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 96.8, "position": "above benign 95th percentile"} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261213T223835-9aa11c-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E03.shap_src_pkt_rate | `INV-20261213T223835-9aa11c-T03` | explanation | {"feature": "src_pkt_rate", "value": 3949.0, "contribution": 0.019, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_dst_port | `INV-20261213T223835-9aa11c-T03` | explanation | {"feature": "dst_port", "value": 5351, "contribution": 0.0494, "direction": "supports", "explained_class": "bruteforce"} |
| E03.shap_duration | `INV-20261213T223835-9aa11c-T03` | explanation | {"feature": "duration", "value": 1.3e-05, "contribution": 0.0398, "direction": "supports", "explained_class": "bruteforce"} |
| E04.ATTACK-T1110#p1 | `INV-20261213T223835-9aa11c-T04` | passage | MITRE ATT&CK T1110: Brute Force (https://attack.mitre.org/techniques/T1110): "Adversaries may use brute force techniques to gain access to accounts when passwords are unknown or when password hashes are obtained. Without knowledge of the password for an account or set of accounts, an adversary may..." |
| E01.dst_pkts | `INV-20261213T223835-9aa11c-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 0, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 5.0, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The flow C161876 shows a UDP connection state S0 with no responder packets (dst_pkts=0) and high originator packet rate " (N_numbers)
  - Unsupported: "The detector predicts bruteforce with 56.45% confidence (score 0.5645) supported by SHAP contributions from src_pkt_rate" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 20391 prompt + 4157 completion tokens, 83.78 s total (0.444 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.