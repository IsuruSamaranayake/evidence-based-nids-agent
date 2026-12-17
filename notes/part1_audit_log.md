# Part 1 audit log

Each audit re-checked the reported claims against the saved files and tested assumptions that had not been tested yet.
Problems found led to the preparation versions v1 -> v2 -> v3 -> v4 (final). Earlier outputs are kept in `archive/`.

## Audit 1 (10 Dec 2026, evening): reported claims vs files
| Finding | Action |
|---|---|
| Notes said 40 model features; the real count is 38 | Corrected |
| "Bootstrap CI proves the score is stable" overclaimed: the CI covers test-set sampling only | Reworded; added training-seed variation (`src/seed_variation.py`) |
| "Agent may use scores as probabilities" overclaimed: calibration was measured on balanced, noisy test data | Reworded as "model confidence" |
| The DNS/STUN explanation of benign->bruteforce errors was measured on LightGBM but stated for RF; some numbers were typed by hand | All report numbers now computed from the chosen model's files |
| Category-level F1 hid weak sub-types: sql_injection and xss mostly missed | Added sub-type table (Step 4b) |

## Audit 2 (10-11 Dec 2026, night): new checks
1. **Repeated sub-type counts.** dir_bruteforce has exactly 28,566 rows, equal to the bruteforce total; portscan_tcp has exactly
   100,000. Check: dir_bruteforce and bruteforce share 0 connection IDs and 0 (history, dst_port, duration) matches;
   all dir_bruteforce flows go to port 80 on 192.168.0.10. Conclusion: distinct rows; probably subsampling by the dataset authors.
2. **Same connection in several rows (leakage).** 119,551 rows repeat a Zeek uid (5,403 connections, 124,954 rows in total,
   up to 32,400 rows per connection). Labels never differ within a uid. 4,882 of these connections are fully identical rows;
   the rest differ only in http_trans_depth, files_total_bytes, is_GET_mthd or http_status_error (the CSV joins conn.log with
   http.log/files.log). In the v1 split, 220 connections spanned more than one split and **2,796 of 33,426 test rows (8.4%)** [corrected in Audit 4: 2,793, of which 2,755 benign]
   belonged to a connection that also had rows in train (2,758 of them benign).
   - Fix v2: split groups = connected components of {feature-vector hash} -- {uid}.
3. **v2 scores went up (macro-F1 0.926 -> 0.934, FPR 12.9% -> 8.3%).** Removing leakage should not raise scores, so this was
   investigated. One benign connection contributed **4,969 of 8,338 benign test rows (60%)**, all predicted benign. On the
   other benign test rows, accuracy was 0.796 (a false-positive rate of about 20%). Connection-level FPR was 21.4%.
   [Audit 4: the 4,969 / 8,338 (60%) figure is re-verified; the accuracy and FPR figures in this item were not re-verified and are not used in the report.]
   - Fix v3: merge to one row per connection (HTTP/file fields aggregated: max, file bytes summed), then dedup and group split.
     Largest split group is now 5 rows; 0 shared vectors and 0 shared connections across splits.
4. **Training-seed variation (v3):** macro-F1 0.9126 +/- 0.0005 SD, FPR 0.133 +/- 0.0008 over 3 seeds.

## Lessons for the report
- A score that improves after removing leakage is a warning sign, not good news; here it exposed a test set dominated by one session.
- The unit of evaluation must match the unit of the event: one network connection = one row.

## Audit 3 (11 Dec 2026, early morning): independent re-check of v3
1. **Version-history numbers vs archive:** v1 0.926 / 12.9%, v2 0.934 / 8.3% re-read from `archive/*/detector/5class_rf/metrics.json`. Match the report.
2. **Bug in the v3 connection merge (fixed in v4).** All 5,403 multi-row connections are an exact cross-join of
   http.log transactions x files.log entries (e.g. 180 x 180 = 32,400 rows; verified for 5,403 of 5,403, logged as
   `multi_row_connections_consistent_with_cross_join`). v3 summed `files_total_bytes` over every row, which counted each
   file once per HTTP transaction: 474 connections had inflated values (median 2x, up to 180x).
   [Corrected in Audit 4: 474 is the number of merged connections that have any file bytes. The number with inflated
   values is 341 (median 5x, up to 180x), now computed inside prepare_data.py and logged in prep_log.json.]
   - Fix v4: file bytes are summed over the rows of one transaction (smallest http_trans_depth), i.e. once per file.
   - Effect: RF 5-class test macro-F1 0.9123 -> 0.9119, FPR 13.4% -> 13.5%.
     Small, as expected (one feature, mostly benign connections), but the agent will quote feature values as evidence,
     so they must be correct. v3 outputs kept in `archive/split_v3_filebytes_sum/`.
3. **EDA medians describe deduplicated data, not raw traffic.** Example: flood median duration is 0.0003 s in the raw data
   but 16.3 s after duplicate removal, because removal collapses the many identical short flood flows. Note added to
   EDA_REPORT; box-plot axis now states the +0.001 log offset and hidden outliers.
4. **Stale reference:** `prepare_data.py` docstring pointed to a DATA_CARD.md that does not exist. Corrected.
5. **Reproducibility:** `src/verify_reproduction.py` rebuilds data and the chosen model from the raw CSV in a separate
   folder. Linux result: PASS (identical data, agreement with reported predictions 100.0000%,
   macro-F1 0.9119 (reported 0.9119), FPR 0.1350 (reported 0.1350)). Windows run: pending (see README).
6. **Seed variation (v4):** macro-F1 0.9127 +/- 0.0008 SD, FPR 0.133 +/- 0.0005 over 3 seeds.

## Lesson added
- Merging joined log rows needs the join structure: max is safe for flags, but sums must count each underlying record once.

## Audit 4 (11 Dec 2026, morning): traceability of every reported claim
1. **Report numbers vs saved files:** Step 2, 3, 4 and 4b tables re-read against `trust_checks.json` and `metrics.json`. All match.
2. **Version-history claims were not reproducible** (the v1/v2 code was never archived). `src/audit/verify_history_claims.py` now
   rebuilds the v1 and v2 splits from the raw CSV; both rebuilds match the archived split class counts exactly.
   - v1: 2,793 test rows (8.4%) share a connection with train, 2,755 benign (earlier log said 2,796 / 2,758).
   - v2: largest benign connection = 4,969 of 8,338 benign test rows (60%). Confirmed.
   - The report now reads these from `results/audit_history_claims.json`; no hand-typed numbers remain in the report.
3. **Own error in Audit 3:** "474 connections, median 2x" counted every merged connection with files. The overcounted set is
   341 connections (median 5x, max 180x). Now computed in `prepare_data.py` (`files_bytes_overcount_if_summed_all_rows`).
   Re-running preparation gave byte-identical data (verify_reproduction PASS).
4. **Process honesty:** the report said the selection rule was "fixed before looking at test results". Not true: the first
   exploratory runs printed test scores before the rule was written. Reworded; all decisions still use validation results only.
5. **Small samples:** sub-type rates now carry 95% Wilson intervals (sql_injection n=20: 0.10, CI 0.03-0.30).

## Open items carried into Part 2
- Windows reproduction run (README, step 6) still pending.
- Design decision for the traffic-inspection tool: whether the agent may see IP addresses. Benign traffic almost never
  touches the victim host (41 of 40,000), so showing dst_ip would let the agent use the same shortcut that inflated the
  victim-scoped run. To be decided and documented before the tools are built.

## Audit 5 (11 Dec 2026, evening): full clean rebuild from the README
Method: copied only `src/`, `requirements.txt`, the raw CSV and the archived v1-v3 metrics into an empty folder and ran every
README step in order. Then compared every output with the project.
1. **Bug: fresh-clone crash.** `train_detector.py` did not create `models/`, so a fresh copy (e.g. a GitHub clone) crashed when
   saving the first model. Fixed (folder created on demand).
2. **LightGBM was not bit-reproducible** (multi-threaded training): two identical runs gave different model files; for the
   6-class model 0.11% of test predictions and the 5th decimal of macro-F1 changed. Fixed with `deterministic=True,
   force_row_wise=True`; two runs in two folders now give identical files (5-class `e8f57603b5b9`, 6-class `6a00e70edd6d`).
   LightGBM results regenerated; no decision changes (RF wins on validation macro-F1 0.9117 vs 0.9057). Random Forest
   models were already byte-identical.
3. **Result of the clean rebuild:** all 5 model files byte-identical; processed data, prep_log, eda_stats, trust_checks,
   seed_variation, audit_history_claims and EDA_REPORT identical. SELECTION_REPORT differs only in wall-clock training times.
4. **Requirement gap:** the report did not show macro precision/recall, the per-class precision/recall/F1 table or confusion-matrix
   counts (only JSON and a PNG). Added "Full test metrics (PDF Part 1.2)". Checked by hand: FPR = (553+249+3+1)/5,970 = 0.135;
   attack detection = 1 - 1,130/27,467 = 0.959.
5. Matplotlib deprecation (`labels` -> `tick_labels` in boxplot) removed so the EDA runs warning-free.

## Windows reproduction (11 Dec 2026, 22:28)
`python src/verify_reproduction.py` on the user's laptop: **PASS** on all checks
(Windows-11-10.0.26300-SP0, Python 3.12.4, pandas 2.3.3, numpy 2.2.6, scikit-learn 1.5.2, 71.5 s).
Identical processed data and benign reference, 100% identical test predictions, macro-F1 and FPR equal to the reported values.
Part 1 is reproducible on both Linux and Windows. Result file: `results/reproduction_check_windows.json`.
