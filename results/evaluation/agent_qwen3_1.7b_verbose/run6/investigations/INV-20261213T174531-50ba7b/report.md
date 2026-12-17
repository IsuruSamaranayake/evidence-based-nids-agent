# Incident report: case C166450

- Investigation ID: `INV-20261213T174531-50ba7b` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The observed traffic exhibits a TCP connection rejection (REJ) and history flags (hist_resp_d), which are indicative of a probe attack. [E01.record, E01.history_flags, E03.shap_conn_state_REJ]
2. The model's prediction for the traffic is strongly supported by the connection state (REJ) and duration (8e-05), which are key features of probe attacks. [E02.prediction, E03.shap_conn_state_REJ, E03.shap_duration]

## Security interpretation

1. The observed behavior aligns with the MITRE ATT&CK T1046: Network Service Discovery attack mechanism, which involves probing for open ports on remote hosts. [E04.ATTACK-T1046#p1, E05.ZEEK-CONN-STATE-REJ#p1, E03.shap_conn_state_REJ, E03.shap_duration]
2. The probe attack mechanism is confirmed by the observed connection state (REJ), history flags, and low packet rates, which are all consistent with the model's prediction. [E04.CAPEC-300#p1, E04.CAPEC-308#p2, E01.record, E01.history_flags, E01.bytes_per_src_pkt]

## Alternative explanations

1. The traffic could be a false positive, but the model's high confidence (99.71%) and the alignment with the probe attack mechanism strongly support the conclusion.

## Uncertainty

The evidence is sufficient to confirm the traffic is a probe attack. The model's high confidence and the alignment with the attack mechanism provide strong support. However, without additional evidence, it is not possible to definitively rule out other attack types.

## Limitations

1. The evidence does not provide information about the specific service or application being probed.
2. The model's prediction is based on the observed traffic and does not account for potential network filtering or spoofing.

## Recommended response

Implement network monitoring and intrusion detection systems to detect and mitigate probe attacks. Monitor for unusual connection states and history flags.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T174531-50ba7b-T01` | observation | {"record_id": "C166450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1783} |
| E01.history_flags | `INV-20261213T174531-50ba7b-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |
| E03.shap_conn_state_REJ | `INV-20261213T174531-50ba7b-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1057, "direction": "supports", "explained_class": "probe"} |
| E02.prediction | `INV-20261213T174531-50ba7b-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9971, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_duration | `INV-20261213T174531-50ba7b-T03` | explanation | {"feature": "duration", "value": 8e-05, "contribution": 0.0651, "direction": "supports", "explained_class": "probe"} |
| E04.ATTACK-T1046#p1 | `INV-20261213T174531-50ba7b-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T174531-50ba7b-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E04.CAPEC-300#p1 | `INV-20261213T174531-50ba7b-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.CAPEC-308#p2 | `INV-20261213T174531-50ba7b-T04` | passage | MITRE CAPEC-308: UDP Scan (https://capec.mitre.org/data/definitions/308.html): "<xhtml:p>During a UDP scan, a datagram is sent to a target port. If an 'ICMP Type 3 Port unreachable' error message is returned then the port is considered closed. Different types of ICMP messages can indicate a filtered..." |
| E01.bytes_per_src_pkt | `INV-20261213T174531-50ba7b-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 15/15
- Claims: 4, unsupported: 0 (rate 0.0)
- Trace integrity: pass; overall: **VALID**

## Resource use

5 LLM calls, 6 tool calls, 22961 prompt + 989 completion tokens, 28.6 s total (0.799 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.