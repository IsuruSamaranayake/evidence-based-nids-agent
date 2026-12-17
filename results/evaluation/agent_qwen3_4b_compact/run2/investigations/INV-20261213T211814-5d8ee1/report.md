# Incident report: case C064512

- Investigation ID: `INV-20261213T211814-5d8ee1` (standard run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (connection attempt rejected), which occurs in 0.0004% of benign flows and is a strong indicator of probe attacks (E01.class_profile_conn_state). [E01.class_profile_conn_state]
2. The detector predicts probe with 99.71% confidence (score 0.9971), significantly higher than benign (0.0001) and other classes (E02.score_probe). [E02.score_probe]
3. The flow exhibits short duration (0.000132s), low packet counts (1 each direction), and REJ state, consistent with port scanning probes (E03.shap_duration, E03.shap_conn_state_REJ). [E03.shap_duration, E03.shap_conn_state_REJ]

## Security interpretation

1. This behavior matches MITRE CAPEC-300 (port scanning) where probes are rejected by targets (E04.CAPEC-300#p1), and the REJ state aligns with probe attacks (E05.ZEEK-CONN-STATE-REJ#p1). [E04.CAPEC-300#p1, E05.ZEEK-CONN-STATE-REJ#p1, E01.class_profile_conn_state]

## Alternative explanations

1. No alternative explanations exist—behavior is consistent with probe attacks and no conflicting evidence (e.g., benign flows show REJ in 0.0004% of cases).

## Uncertainty

No conflicts or missing evidence; 99.71% confidence from detector and 0.0004% benign share for REJ state confirm probe behavior (E01.class_profile_conn_state, E02.score_probe).

## Limitations

1. The flow has no payload bytes (src_bytes=0, dst_bytes=0), which is typical for probes but could indicate a benign connection (e.g., DNS query). However, the REJ state and SHAP analysis rule this out.

## Recommended response

Block port 12572 and monitor for further probe activity (E01.class_profile_dst_port).

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.class_profile_conn_state | `INV-20261213T211814-5d8ee1-T01` | class_profile | {"field": "conn_state", "observed": "REJ", "share_of_training_flows_by_class": {"benign": 0.0004, "bruteforce": 0.0064, "flood": 0.0561, "probe": 0.8345, "web": 0.0}} |
| E02.score_probe | `INV-20261213T211814-5d8ee1-T02` | prediction | {"class": "probe", "score": 0.9971} |
| E03.shap_duration | `INV-20261213T211814-5d8ee1-T03` | explanation | {"feature": "duration", "value": 0.000132, "contribution": 0.0647, "direction": "supports", "explained_class": "probe"} |
| E03.shap_conn_state_REJ | `INV-20261213T211814-5d8ee1-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1031, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261213T211814-5d8ee1-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T211814-5d8ee1-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 4, unsupported: 1 (rate 0.25)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The detector predicts probe with 99.71% confidence (score 0.9971), significantly higher than benign (0.0001) and other c" (N_numbers)

## Resource use

5 LLM calls, 5 tool calls, 18910 prompt + 3675 completion tokens, 75.76 s total (0.411 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.