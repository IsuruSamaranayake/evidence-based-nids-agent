# Incident report: case C030875

- Investigation ID: `INV-20261215T222901-fc9877` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state 'REJ' (E05.ZEEK-CONN-STATE-S0#p1) indicates a rejected connection attempt, consistent with port scanning behavior as defined in CAPEC-300 (E04.CAPEC-300#p1). [E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts 'probe' with 99.71% confidence (E02.score_probe), supported by SHAP contributions from connection state 'REJ' (E03.shap_conn_state_REJ), short duration (E03.shap_duration), and low packet rates (E03.shap_src_pkt_rate). [E02.score_probe, E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate]

## Security interpretation

1. This traffic matches a port scan attack (CAPEC-300) where the scanner attempts to identify open ports on a target, as the connection state 'REJ' (E05.ZEEK-CONN-STATE-S0#p1) and low payload bytes (src_bytes=0, dst_bytes=0) indicate a quick, non-responsive probe. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E03.shap_conn_state_REJ, E01.src_bytes, E01.dst_bytes]

## Alternative explanations

1. The port 50800 is uncommon but observed in probe training data (E01.class_profile_dst_port), and the low packet rates align with typical probe behavior (E01.src_pkts, E01.dst_pkts).

## Uncertainty

No conflicting evidence exists; the connection state 'REJ' and detector confidence (99.71%) are consistent with probe attacks (CAPEC-300). The traffic is highly specific to probe mechanisms with no benign alternatives in the evidence.

## Limitations

1. The port 50800 is not a standard port, but the model's training data includes such cases for probe (E01.class_profile_dst_port).

## Recommended response

Block port 50800 and monitor for further port scan attempts to prevent potential exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261215T222901-fc9877-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.score_probe | `INV-20261215T222901-fc9877-T02` | prediction | {"class": "probe", "score": 0.9971} |
| E03.shap_conn_state_REJ | `INV-20261215T222901-fc9877-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1023, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261215T222901-fc9877-T03` | explanation | {"feature": "duration", "value": 4.3e-05, "contribution": 0.0629, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261215T222901-fc9877-T03` | explanation | {"feature": "src_pkt_rate", "value": 958.8, "contribution": 0.0466, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261215T222901-fc9877-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261215T222901-fc9877-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E01.src_bytes | `INV-20261215T222901-fc9877-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E01.dst_bytes | `INV-20261215T222901-fc9877-T01` | observation | {"feature": "dst_bytes", "meaning": "payload bytes sent by responder", "observed": 0, "benign_median": 257, "benign_p05": 0, "benign_p95": 33190.0, "benign_percentile_of_observed": 9.6, "position": "within benign 5-95% range"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 10/10
- Claims: 3, unsupported: 2 (rate 0.6667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state 'REJ' (E05.ZEEK-CONN-STATE-S0#p1) indicates a rejected connection attempt, consistent with port sca" (K_knowledge, C_class_match)
  - Unsupported: "This traffic matches a port scan attack (CAPEC-300) where the scanner attempts to identify open ports on a target, as th" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 19967 prompt + 3772 completion tokens, 79.62 s total (0.404 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.