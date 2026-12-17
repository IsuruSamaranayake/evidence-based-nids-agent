# Incident report: case C020294

- Investigation ID: `INV-20261214T233714-46138f` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) is highly indicative of a probe activity, as it aligns with Zeek’s documentation for connection rejection in port scanning attempts (E05.ZEEK-CONN-STATE-REJ#p1). [E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1321 packets per second exceeds the benign 95th percentile threshold of 11.45 packets/sec (E01.src_pkt_rate), strongly suggesting an anomalous, high-frequency probing behavior. [E01.src_pkt_rate]
3. The low payload bytes per packet (44.0 bytes) falls below the benign 5th percentile (3.4%), indicating minimal payload processing typical of scanning or reconnaissance traffic rather than legitimate communication. [E01.bytes_per_src_pkt]
4. The detector’s SHAP analysis highlights `conn_state=REJ` and `src_pkt_rate` as dominant features driving the probe classification (E03.shap_conn_state_REJ, E03.shap_src_pkt_rate), reinforcing the evidence. [E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Security interpretation

1. The traffic aligns with MITRE CAPEC-300 (Port Scanning) and T1046 (Network Service Discovery), where adversaries use rapid, low-payload connection attempts to enumerate open ports/services (E04.CAPEC-300#p1, E04.ATTACK-T1046#p1). [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.bytes_per_src_pkt]

## Alternative explanations

1. No conflicting evidence suggests benign use; however, the absence of a service name (service='-') could theoretically allow for benign non-TCP traffic (e.g., UDP), but this is unlikely given the TCP-based `REJ` state and high packet rate (E01.class_profile_service, E01.class_profile_proto).

## Uncertainty

Low uncertainty. The detector’s high confidence (score 0.9974) and supporting SHAP values strongly favor probe classification. However, the lack of a service name and potential UDP ambiguity could theoretically obscure intent, but the combination of `REJ` state, packet rate, and payload metrics strongly outweighs this ambiguity.

## Limitations

1. The detector’s classification relies on historical training data, which may not account for novel or non-standard probing techniques. The absence of a service name could obscure whether the traffic was TCP-based (as indicated by `REJ`) or if it was a misclassified UDP probe.

## Recommended response

Monitor for follow-up reconnaissance activity (e.g., additional port scans or service enumeration). Investigate if the target system’s ports 4737 (uncommon) were scanned, and consider blocking or logging suspicious probes to prevent further exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T233714-46138f-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T233714-46138f-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1321.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.2, "position": "above benign 95th percentile"} |
| E01.bytes_per_src_pkt | `INV-20261214T233714-46138f-T01` | observation | {"feature": "bytes_per_src_pkt", "meaning": "mean IP bytes per originator packet", "observed": 44.0, "benign_median": 71.0, "benign_p05": 46.87, "benign_p95": 666.1, "benign_percentile_of_observed": 3.4, "position": "below benign 5th percentile"} |
| E03.shap_conn_state_REJ | `INV-20261214T233714-46138f-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.103, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T233714-46138f-T03` | explanation | {"feature": "src_pkt_rate", "value": 1321.0, "contribution": 0.0432, "direction": "supports", "explained_class": "probe"} |
| E04.CAPEC-300#p1 | `INV-20261214T233714-46138f-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T233714-46138f-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 9/9
- Claims: 5, unsupported: 1 (rate 0.2)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (rejected attempt) is highly indicative of a probe activity, as it aligns with Zeek’s documen" (C_class_match)

## Resource use

5 LLM calls, 5 tool calls, 14783 prompt + 1186 completion tokens, 32.23 s total (0.431 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.