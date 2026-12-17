# Repository preparation checklist (started 14 Dec 2026)

Privacy scan of files that would go to the public repository, for user names and absolute paths
(patterns: user names, `C:\Users`, cloud-workspace paths). Nothing has been deleted or changed by the scan.

Scanned 14 Dec ~08:00: README.md, notes/*.md (all), results/qa/qa_report.md, results/evaluation/analysis/*,
results/evaluation/run3_log.txt, overnight_v3_log.txt, setB_log.txt, setB2_log.txt.

Needs sanitising before publication:
- `results/evaluation/overnight_log.txt` (run 1, old laptop; UTF-16): 2 lines from a CodeCarbon deprecation warning
  contain the old laptop's absolute project path with a user name. Plan: publish a copy with the path replaced by
  `<project>` and say so in the file header (or omit the log and keep the rows/summary files, which do not contain it).

Still to scan before publication:
- run4_log.txt .. run7_log.txt (same format as run3_log.txt, expected clean), all codecarbon/emissions.csv files,
  results/evaluation/*/run*/summary.json (environment block), results/investigations/ and archive/ folders,
  data/repro_check/, reproduction check JSON files, git history if a repository was already initialised.

Exclude from the repository (size or licence): data/raw (dataset, CC BY 4.0, link and cite instead), models/llm
(GGUF, 1.36 GB; document the Ollama model ID and SHA-256 instead), data/repro_check (regenerated).

## Scan of 14 Dec 2026 (about 12:30) and the export script
- Scanned: every top-level log in results/evaluation (overnight, overnight_v3, run3-7, setB, setB2), all run scripts,
  .gitignore, requirements, notes, src, configs, analysis files, set B rows/summaries/traces, a CodeCarbon CSV, and the
  250 files of the workspace mirror. Only `results/evaluation/overnight_log.txt` contains a home-folder path (2 lines,
  old laptop; Python FutureWarning). CodeCarbon CSVs hold hardware model names only (CPU/GPU model, OS build), no
  user or computer name. Traces and summaries hold relative paths only.
- `results/evaluation/battery_report_2026-12-13.html` contains the OLD laptop's computer name, model and battery serial
  number: excluded from the public copy (its relevant numbers are quoted in notes/part4_evaluation_plan.md).
- Not scanned file by file (too many from here): per-investigation folders of all runs and `archive/`. They are covered
  by `src/export_repo.py`, which re-scans EVERY text file of the copy and stops if anything identifying remains.
- Public copy: `python src/export_repo.py --dest ../nids-agent-public` (tested 14 Dec on a planted test project:
  paths in UTF-8, UTF-16 and JSON-escaped text replaced by "~", computer name replaced, raw data/models/battery report
  excluded, the script copies itself unchanged, and a leftover bare user name stops the export with exit code 1).
- Still to decide: include the trained detector model (48.9 MB, `--include-detector`) or let users rebuild it
  (`python src/train_detector.py --scheme 5 --model rf`, about 30 s after data preparation).
