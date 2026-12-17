# Day 1 findings: data preparation and detector (10 Dec 2026)

> The authoritative, auto-generated record of the detector decision is `results/detector/SELECTION_REPORT.md`
> (chosen model: Random Forest, 5-class). This file holds the working notes and dataset provenance.

## Dataset
- NetsLab-5GORAN-IDD, file `Network_Dataset.csv` (Zeek conn-log flows), 1,723,817 rows, 26 columns.
- SHA-256: 656ff0fe4a5b2a4234a6916d2a24e57ba96a1302fb01f5ea3d32aea3090420f9
- Source: Kaggle netslabdemo/netslab-5g-oran-idd (NetsLab), page "Updated a year ago" as seen on 10 Dec 2026.
  No Kaggle version selector shown. Downloaded 10 Dec 2026; the SHA-256 above identifies the exact file.
- Licence: CC BY 4.0 (Attribution 4.0 International).
- Citation (required by the dataset authors): Civciss, A., Ravihansa, V., Abed Zadeh, F., Sandeepa, C. & Liyanage, M.,
  2025. Silent Signals, Loud Threats: Using dApps for Radio Signal Intelligence-based Intrusion Detection in 5G O-RAN.
  Proc. IEEE GLOBECOM 2025: Communication & Information Systems Security.
- Internal dataset versions: "Attack (Legacy) Version 1" (flooding only) and the newer Version 2 folders (adds Probe,
  BruteForce, Web). Network_Dataset.csv is described as the combined network-layer summary of all attacks;
  its attack categories match Version 2. Used file: Network_Dataset.csv only (higher-layer Zeek features).
  Not used: Lower_Layer_Data.db (radio telemetry), per-category pcap/txt folders.
- Testbed: OpenAirInterface 5G O-RAN (1 O-CU, 2 O-DU, 1 O-RU), traffic captured at the O-CU with Wireshark,
  flow features extracted with Zeek (conn.log, http.log, files.log).
- Documented attack tools: nping, hping3, Slowloris.py (DoS/DDoS); Nmap, Masscan, Xprobe2 (Probe);
  Hydra, Medusa (BruteForce); Gobuster, Sqlmap, DVWA, XSStrike (Web).
- Key documentation fact: "2 physical devices acting as both benign clients and attack sources". The same UEs generate
  normal traffic during attack sessions, which explains the session-level label noise found in Experiment 2.
- Documentation vs data mismatch: the page lists HTTP floods under DoS/DDoS, but in the CSV http_flood flows
  (254,314) are labelled attack_category = web. We keep the CSV labels and note this.
- Classes (raw): dos 632,507; ddos 420,282; web 288,304; probe 183,293; benign 170,865; bruteforce 28,566.
- No timestamp column, so a temporal split is not possible.

## Preparation (src/prepare_data.py)
- Not features: uid, src_ip, dst_ip, src_port (identifiers / shortcut risk); attack_category, attack_type,
  traffic_type (label-derived; scoring file only). ip_proto dropped (duplicate of proto).
- Features (38 before one-hot): 14 numeric Zeek fields, 15 binary Zeek history flags + history length,
  5 ratio/rate features, 3 categorical (proto, service, conn_state; one-hot, min frequency 20, fitted on train).
- Exact (feature vector, label) duplicates removed: 60% of dos, 61% ddos, 45% web, 15% probe, 55% benign, 20% bruteforce.
- 11,344 unique feature vectors carry conflicting labels (25,582 rows): irreducible label noise.
- Sampling: up to 40,000 unique flows per class (seed 42); bruteforce has 22,900.
- Split 70/15/15 assigned per unique feature vector. Leakage check: 0 shared vectors train-test, train-val, val-test.
- Benign reference statistics fitted on train benign flows only (data/processed/benign_reference.json).

## Detector results (TEST split, official labels)
| Model | Classes | Acc | Macro-F1 (95% CI) | FPR | Attack DR | ECE | Size | Train |
|---|---|---|---|---|---|---|---|---|
| LightGBM | 5 | 0.939 | 0.926 (0.923-0.929) | 0.157 | 0.983 | 0.012 | 9.2 MB | 96 s |
| RandomForest | 5 | 0.938 | 0.926 (0.923-0.929) | 0.129 | 0.974 | 0.008 | 41.8 MB | 26 s |
| LightGBM | 6 | 0.917 | 0.911 (0.908-0.914) | 0.162 | 0.984 | 0.012 | - | - |

## Experiment 1: DoS vs DDoS (H1: indistinguishable at flow level)
- 6-class model: dos F1 0.903, ddos F1 0.895; 6.1% of flood flows swapped between dos and ddos.
- Collapsing the 6-class predictions to 5 classes gives macro-F1 0.926, the same as the 5-class model (0.926).
- Conclusion: the two are partly separable (89% correct), so H1 is only partly supported. Merging costs
  nothing on the other classes; the only information lost is the dos/ddos distinction.

## Experiment 2: session-level label noise (main source of error)
- Only 39.9% of bruteforce-labelled flows involve the victim 192.168.0.10; flood 75%, probe 96%, web 98%.
- The rest are background traffic (DNS to 127.0.0.53, HTTPS 443, STUN 3478) labelled with the session's attack name.
- 696 benign test flows were predicted bruteforce. They are mostly DNS (port 53) and STUN (3478) traffic,
  the same background traffic that appears under the bruteforce label.
- Sensitivity run (--victim-scoped: drop attack-labelled flows not involving the victim; IPs used only
  to filter labels): macro-F1 0.999, FPR 0.0002.
- Caveat: only 24 of 40,000 benign flows involve the victim. In the victim-scoped setting the task partly
  becomes "testbed-server traffic vs internet traffic", so 0.999 is an optimistic upper bound, not evidence
  of generalisation.
