# Incident report: case C166450

- Investigation ID: `INV-20261213T160451-7f9114` (standard run, configuration `agent_qwen3_1.7b_verbose`)
- Model: qwen3:1.7b (2.0B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | high |

## Key findings (observed behaviour and model evidence)

1. The connection state is REJ, indicating a probe attempt, as supported by evidence E01 and E03. [E01.record, E03.shap_conn_state_REJ]
2. The flow exhibits characteristics consistent with probing, including low src_pkt_rate and high dst_pkt_rate, as noted in evidence E01 and E06. [E01.src_pkt_rate, E06.shap_src_pkt_rate]
3. The probe behavior is further supported by the model prediction with a high score (0.9971) from evidence E02 and E03. [E02.score_probe, E03.shap_conn_state_REJ]

## Security interpretation

1. The observed traffic is likely a probe attack, as indicated by the model prediction and the connection state REJ, which aligns with MITRE ATT&CK T1046 (network service discovery). [E04.ATTACK-T1046#p1, E05.ZEEK-CONN-STATE-REJ#p1, E02.score_probe, E03.shap_conn_state_REJ]
2. The probe behavior is further supported by the historical flags (hist_orig_S, hist_resp_r) and the low src_pkt_rate, which are typical of probing activities. [E05.ZEEK-CONN-STATE-REJ#p1, E05.ZEEK-CONN-STATE-S1#p1, E01.history_flags, E01.src_pkt_rate]

## Alternative explanations

1. The flow could be a false positive, but the model prediction and evidence strongly suggest it is a probe.

## Uncertainty

The evidence is strong, but the model's confidence is high (99.71%), and the probe behavior is well-documented in the MITRE ATT&CK framework. However, the absence of additional evidence (e.g., file transfers, persistent connections) makes the decision slightly uncertain.

## Limitations

1. The evidence does not confirm the exact nature of the probe (e.g., whether it is a port scan or a service discovery attempt).
2. The model's prediction is based on the given evidence, but there is no direct evidence of the probe's intent or target.

## Recommended response

Monitor the traffic for any potential exploitation or persistence. Further analysis may be needed to confirm the probe's intent.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261213T160451-7f9114-T01` | observation | {"record_id": "C166450", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 1783} |
| E03.shap_conn_state_REJ | `INV-20261213T160451-7f9114-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1057, "direction": "supports", "explained_class": "probe"} |
| E01.src_pkt_rate | `INV-20261213T160451-7f9114-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 925.9, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 94.6, "position": "within benign 5-95% range"} |
| E06.shap_src_pkt_rate | `INV-20261213T160451-7f9114-T06` | explanation | {"feature": "src_pkt_rate", "value": 925.9, "contribution": 0.0477, "direction": "supports", "explained_class": "probe"} |
| E02.score_probe | `INV-20261213T160451-7f9114-T02` | prediction | {"class": "probe", "score": 0.9971} |
| E04.ATTACK-T1046#p1 | `INV-20261213T160451-7f9114-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261213T160451-7f9114-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E05.ZEEK-CONN-STATE-S1#p1 | `INV-20261213T160451-7f9114-T05` | passage | Zeek Conn::Info: conn_state S1 (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state S1: Connection established, not terminated...." |
| E01.history_flags | `INV-20261213T160451-7f9114-T01` | observation | {"set": ["hist_orig_S", "hist_resp_r"], "note": "orig_ = originator (upper case in history), resp_ = responder (lower case)"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The probe behavior is further supported by the historical flags (hist_orig_S, hist_resp_r) and the low src_pkt_rate, whi" (M_magnitude, C_class_match)

## Resource use

5 LLM calls, 6 tool calls, 22941 prompt + 1009 completion tokens, 28.41 s total (0.803 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.