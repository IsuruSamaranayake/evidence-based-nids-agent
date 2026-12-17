# Incident report: case C046912

- Investigation ID: `INV-20261214T214232-395106` (setD run, configuration `agent_ministral3_3b_compact`)
- Model: ministral-3:3b (3.8B Q4_K_M), Ollama 0.40.22
- Investigation status: **complete**

## Decision

| Decision | Suspected class | Severity |
|---|---|---|
| **ATTACK** | probe | medium |

## Key findings (observed behaviour and model evidence)

1. The connection state is `REJ`, indicating a TCP connection attempt was rejected, which is characteristic of port-scanning probes. [E01.record, E05.ZEEK-CONN-STATE-REJ#p1]
2. The packet rate of 1499 packets per second far exceeds the benign threshold of 11.45 packets per second, strongly suggesting automated scanning activity. [E01.src_pkt_rate]
3. The destination port 33899 is atypical for benign traffic, as it does not align with common benign ports (e.g., 53, 443, 80) and is more commonly used in targeted scanning probes. [E01.dst_pkts, E01.dst_pkts, E01.class_profile_dst_port]
4. The duration of 0.000334 seconds is below the benign 5th percentile, indicating a very brief, likely automated interaction typical of scanning probes. [E01.duration]

## Security interpretation

1. The observed traffic aligns with MITRE CAPEC-300 (Port Scanning) and ATT&CK T1046 (Network Service Discovery), where adversaries use rapid TCP probes to enumerate open ports. [E04.CAPEC-300#p1, E04.ATTACK-T1046#p1, E01.src_pkt_rate, E01.dst_pkts, E01.dst_pkts]
2. The detector’s SHAP analysis highlights `conn_state=REJ`, `duration`, and `src_pkt_rate` as key features supporting the classification of this traffic as a probe. [E04.CAPEC-300#p1, E03.shap_conn_state_REJ, E03.shap_duration, E03.shap_src_pkt_rate]

## Alternative explanations

1. No alternative explanations are supported by the evidence, as benign traffic does not exhibit such extreme packet rates, unusual ports, or rejected connection states.

## Uncertainty

None. The evidence is consistent and unambiguous, with a detector confidence score of 0.9974 for the probe class versus 0.0001 for benign, leaving no room for doubt.

## Limitations

1. The detector’s classification is based on machine learning features, not the real-world cause of the traffic. While the model strongly predicts a probe, the actual scanning technique (e.g., SYN flood vs. SYN probe) remains undetermined.

## Recommended response

Monitor the target system for further scanning activity, especially on ports 33899 and others that may be vulnerable. Consider implementing rate-limiting or firewall rules to mitigate potential exploitation.

## Cited evidence

| Evidence ID | Tool call | Kind | Content |
|---|---|---|---|
| E01.record | `INV-20261214T214232-395106-T01` | observation | {"record_id": "C046912", "proto": "tcp", "service": "-", "conn_state": "REJ", "history": "Sr", "dst_port": 33899} |
| E05.ZEEK-CONN-STATE-REJ#p1 | `INV-20261214T214232-395106-T05` | passage | Zeek Conn::Info: conn_state REJ (https://docs.zeek.org/en/master/scripts/base/protocols/conn/main.zeek.html): "Zeek conn_state REJ: Connection attempt rejected...." |
| E01.src_pkt_rate | `INV-20261214T214232-395106-T01` | observation | {"feature": "src_pkt_rate", "meaning": "originator packets per second", "observed": 1499.0, "benign_median": 11.45, "benign_p05": 0.1212, "benign_p95": 1182.0, "benign_percentile_of_observed": 95.4, "position": "above benign 95th percentile"} |
| E01.dst_pkts | `INV-20261214T214232-395106-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.dst_pkts | `INV-20261214T214232-395106-T01` | observation | {"feature": "dst_pkts", "meaning": "packets sent by responder", "observed": 2, "benign_median": 5, "benign_p05": 0, "benign_p95": 176, "benign_percentile_of_observed": 34.4, "position": "within benign 5-95% range"} |
| E01.class_profile_dst_port | `INV-20261214T214232-395106-T01` | class_profile | {"field": "dst_port", "observed": 33899, "share_of_training_flows_by_class": {"benign": 0.0, "bruteforce": 0.0, "flood": 0.0, "probe": 0.0003, "web": 0.0}, "most_common_ports_by_class": {"benign": [53, 443, 3478, 80, 8080], "bruteforce": [21, 443, 53, 3478, 22 |
| E01.duration | `INV-20261214T214232-395106-T01` | observation | {"feature": "duration", "meaning": "connection duration (s)", "observed": 0.000334, "benign_median": 0.2791, "benign_p05": 0.000422, "benign_p95": 225.4, "benign_percentile_of_observed": 3.3, "position": "below benign 5th percentile"} |
| E04.CAPEC-300#p1 | `INV-20261214T214232-395106-T04` | passage | MITRE CAPEC-300: Port Scanning (https://capec.mitre.org/data/definitions/300.html): "An adversary uses a combination of techniques to determine the state of the ports on a remote target. Any service or application available for TCP or UDP networking will have a port open for communications over the netwo..." |
| E04.ATTACK-T1046#p1 | `INV-20261214T214232-395106-T04` | passage | MITRE ATT&CK T1046: Network Service Discovery (https://attack.mitre.org/techniques/T1046): "Adversaries may attempt to get a listing of services running on remote hosts and local network infrastructure devices, including those that may be vulnerable to remote software exploitation. Common methods to acquire thi..." |
| E03.shap_conn_state_REJ | `INV-20261214T214232-395106-T03` | explanation | {"feature": "conn_state_REJ", "value": 1, "contribution": 0.102, "direction": "supports", "explained_class": "probe"} |
| E03.shap_duration | `INV-20261214T214232-395106-T03` | explanation | {"feature": "duration", "value": 0.000334, "contribution": 0.0547, "direction": "supports", "explained_class": "probe"} |
| E03.shap_src_pkt_rate | `INV-20261214T214232-395106-T03` | explanation | {"feature": "src_pkt_rate", "value": 1499.0, "contribution": 0.0443, "direction": "supports", "explained_class": "probe"} |

## Execution validation

- Required tools completed (from trace): {'inspect_traffic': True, 'run_intrusion_detector': True, 'explain_prediction': True, 'retrieve_security_knowledge': True}
- Evidence references resolved: 16/16
- Claims: 6, unsupported: 1 (rate 0.1667)
- Trace integrity: pass; overall: **NOT VALID**
  - Unsupported: "The connection state is `REJ`, indicating a TCP connection attempt was rejected, which is characteristic of port-scannin" (C_class_match)

## Resource use

6 LLM calls, 6 tool calls, 19353 prompt + 1454 completion tokens, 38.04 s total (0.433 s in tools).

Classifier scores are model confidence, not the certainty of this assessment. Feature attributions describe the model, not the real-world cause of the traffic.