"""
Run the evaluation with the detector-anchored agent (v13). Identical to src/evaluate_agent.py (same scoring, same
resource measurement, same output layout); the only difference is that configurations containing "anchor_margin" use
agent.harness_anchored.AnchoredInvestigation. Other configurations (e.g. the paired baseline) use the frozen harness.
Neither evaluate_agent.py nor harness.py is modified.

  python src/evaluate_agent_anchored.py --config configs/agent_qwen3_1.7b_anchored.json \
      --paired-config configs/agent_qwen3_1.7b.json --cases configs/eval_cases_setE_SEALED.json --label setE --run 1
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate_agent as E  # noqa: E402
from agent.harness_anchored import make_investigation  # noqa: E402

E.Investigation = make_investigation

if __name__ == "__main__":
    E.main()
