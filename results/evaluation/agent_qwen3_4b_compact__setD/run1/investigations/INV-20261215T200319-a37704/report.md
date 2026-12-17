# Incident report: case C126307

- Investigation ID: `INV-20261215T200319-a37704` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state REJ (E05.ZEEK-CONN-STATE-REJ#p1) is observed in this flow, which occurs in 0.0004% of benign reference flows (E01.benign_share_conn_state). [E05.ZEEK-CONN-STATE-REJ#p1, E01.benign_share_conn_state]
2. The high source packet rate (1523 packets per second) (E01.src_pkt_rate) exceeds the 95th percentile of benign flows (E01.src_pkt_rate) and aligns with probe scanning behavior. [E01.src_pkt_rate, E01.src_pkt_rate]

## Security interpretation

1. This flow exhibits characteristics of a port scan attack (CAPEC-300, ATT&CK T1046) where REJ states indicate rejected connection attempts (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.benign_share_conn_state, E01.src_pkt_rate]

## Alternative explanations

1. No alternative explanations are supported by the evidence.

## Uncertainty

No conflicting evidence exists; the observed behavior (REJ state, high packet rate) aligns with probe attack mechanisms without ambiguity.

## Limitations

1. The flow duration (0.000313 seconds) is extremely short, but this is consistent with probe scanning (E03.duration).

## Recommended response

Block port 2880 and monitor for further scanning activity.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261215T200319-a37704-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.benign_share_conn_state | `INV-20261215T200319-a37704-T01` | benign_comparison | {"field": "conn_state", "observed": "REJ", "share_of_benign_reference_flows": 0.0004} |
| E01.src_pkt_rate | `INV-20261215T200319-a37704-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.src_pkt_rate | `INV-20261215T200319-a37704-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261215T200319-a37704-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T200319-a37704-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 8/8
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

6 LLM calls, 5 tool calls, 25889 prompt + 4230 completion tokens, 85.28 s total (0.42 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.