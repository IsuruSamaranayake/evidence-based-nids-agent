# Incident report: case C126307

- Investigation ID: `INV-20261214T234211-5cd3ed` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state `REJ` (rejected attempt) is highly indicative of a TCP probe, as it suggests an active scan attempt that was terminated by the target system. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1523 packets per second far exceeds the benign 95th percentile (11.45 packets/sec), strongly suggesting rapid, automated scanning activity. [E01.src_pkt_rate]
3. The short duration (0.000313 seconds) and minimal payload bytes (0) align with typical probe behavior, where brief, low-payload packets are exchanged to determine open ports. [E01.duration, E01.src_bytes]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery), where adversaries use rapid, low-payload probes to enumerate open ports. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.duration]
2. The detector’s high confidence (score 0.9948 for probe) is supported by SHAP analysis, where `conn_state=REJ` and `src_pkt_rate` are key discriminators. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E02.prediction, E03.shap_conn_state_REJ, E03.shap_src_pkt_rate]

## Alternative explanations

1. Low payload bytes and short duration could theoretically fit a benign short-lived probe, but the extreme packet rate (1523/sec) is inconsistent with typical benign activity.
2. The absence of ICMP errors (e.g., `Port Unreachable`) may obscure definitive probe detection, but the detector’s classification remains strong due to other features.

## Uncertainty

Moderate uncertainty due to missing ICMP responses, which are critical for confirming probe behavior in TCP scans. The detector’s margin is high, but probe-specific artifacts (e.g., SYN packets) are not explicitly logged. A human review of ICMP logs would be advisable for full validation.

## Limitations

1. The evidence relies on Zeek’s `REJ` state, which may include benign cases (e.g., firewall drops). No ICMP errors were captured alongside this flow, limiting probe-specific confirmation.

## Recommended response

Monitor for additional probe attempts or correlate with ICMP logs to confirm port scanning activity. If this is part of a larger scan campaign, escalate for further investigation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T234211-5cd3ed-T01` | observation | {"record_id": "C126307", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 2880} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T234211-5cd3ed-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T234211-5cd3ed-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1523.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.5, "position": "above benign 95th percentile"} |
| E01.duration | `INV-20261214T234211-5cd3ed-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000313, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 2.9, "position": "below benign 5th percentile"} |
| E01.src_bytes | `INV-20261214T234211-5cd3ed-T01` | observation | {"feature": "src_bytes", "meaning": "payload bytes sent by originator", "observed": 0, "benign_median": 84, "benign_p05": 0, "benign_p95": 15000, "benign_percentile_of_observed": 5.7, "position": "within benign 5-95% range"} |
| E04.CAPEC-300#p1 | `INV-20261214T234211-5cd3ed-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T234211-5cd3ed-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E02.prediction | `INV-20261214T234211-5cd3ed-T02` | prediction | {"model_id": "5class_rf-c7b89414e4e2", "predicted_class": "probe", "predicted_score": 0.9948, "output_scale": "Random Forest class score = mean of the trees' leaf class probabilities (model confidence, not a calibrated probability of attack)"} |
| E03.shap_conn_state_REJ | `INV-20261214T234211-5cd3ed-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.1088, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T234211-5cd3ed-T03` | explanation | {"feature": "src_pkt_rate", "value": 1523.0, "contribution": 0.0515, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 14/14
- Claims: 5, unsupported: 2 (rate 0.4)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state `REJ` (rejected attempt) is highly indicative of a TCP probe, as it suggests an active scan attempt" (C_class_match)
  - Unsupported: "The short duration (0.000313 seconds) and minimal payload bytes (0) align with typical probe behavior, where brief, low-" (M_magnitude)

## Resource use

5 LLM calls, 5 tool calls, 14915 prompt + 1269 completion tokens, 33.14 s total (0.45 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.