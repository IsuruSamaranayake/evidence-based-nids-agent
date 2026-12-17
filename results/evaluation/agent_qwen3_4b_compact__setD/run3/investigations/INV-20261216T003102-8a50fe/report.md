# Incident report: case C206075

- Investigation ID: `INV-20261216T003102-8a50fe` (setD run, configuration `agent_qwen3_4b_compact`)
- Model: qwen3:4b (4.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ (rejected) as observed in E01.conn_state and explained by E05.ZEEK-CONN-STATE-S0#p1 [E01.record, E05.ZEEK-CONN-STATE-S0#p1]
2. The detector predicts probe with 99.74% confidence using E02.prediction and E03.explanation [E02.prediction, E03.explanation]

## Security interpretation

1. This matches MITRE CAPEC-300 port scanning where connections are rejected (E04.CAPEC-300#p1) and E04.CAPEC-308 UDP scans use ICMP responses for port checks [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.record]

## Alternative explanations

1. Benign flows rarely show REJ state (E01.benign_share_conn_state) and high packet rates (E01.src_pkt_rate) are uncommon in normal traffic

## Uncertainty

No conflicting evidence exists; the REJ state and high packet rate are consistent with probe attacks per security knowledge. Confidence is high (99.74% model score).

## Limitations

1. Port 16993 is non-standard but common in scans (E01.class_profile_dst_port)

## Recommended response

Block port 16993 and monitor for additional scan attempts

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261216T003102-8a50fe-T01` | observation | {"record_id": "C206075", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 16993} |
| E05.ZEEK-CONN-STATE-S0#p1 | `INV-20261216T003102-8a50fe-T05` | passage | Zeek Conn::Info: conn_state S0 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S0: Connection attempt seen, no reply...." |
| E02.prediction | `INV-20261216T003102-8a50fe-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9974, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.explanation | `INV-20261216T003102-8a50fe-T03` | explanation | {"method": "SHAP TreeExplainer, path-dependent algorithm (no background data), shap 0.46.0", "explained_class": "probe", "output_scale": "probability (Random Forest predict_proba)", "base_value": 0.2, "model_score": 0.9974, "sum_of_all_contributions": 0.7974,  |
| E04.CAPEC-300#p1 | `INV-20261216T003102-8a50fe-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261216T003102-8a50fe-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 7/7
- Claims: 3, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

4 LLM calls, 5 tool calls, 14452 prompt + 3130 completion tokens, 54.56 s total (0.393 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.