# Part 1 notes: dataset provenance

> This file holds dataset provenance only. All results are generated, never typed by hand:
> - `results/eda/EDA_REPORT.md`: class distribution, sub-types, missing values, data dictionary, feature profiles
> - `results/detector/SELECTION_REPORT.md`: preparation history, detector comparison, DoS/DDoS merge, trust checks, limitations
> - `notes/part1_audit_log.md`: what each audit found and how it was fixed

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
  normal traffic during attack sessions, which explains the session-level label noise (SELECTION_REPORT Step 5).
- Documentation vs data mismatch: the page lists HTTP floods under DoS/DDoS, but in the CSV http_flood flows
  (254,314) are labelled attack_category = web. We keep the CSV labels and note this.
- No timestamp column, so a temporal split is not possible.
