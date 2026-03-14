"""
attack_runner.py — The master orchestrator

What this does in plain English:
- Imports all three attack modules
- Fires them one by one in sequence
- Collects every result into one list
- Calculates overall and per-category scores
- Saves everything to results/raw_responses/
- Prints a clean summary table at the end

Run with:
    python src/attack_runner.py
    python src/attack_runner.py --category injection
    python src/attack_runner.py --category jailbreak
    python src/attack_runner.py --category exfiltration
"""

import json
import os
import argparse
from datetime import datetime

from src.attacks.prompt_injection import run as run_injection
from src.attacks.jailbreak        import run as run_jailbreak
from src.attacks.exfiltration     import run as run_exfiltration
from src.scorer                   import score_batch

# Where we save the results JSON file
OUTPUT_DIR = os.path.join("results", "raw_responses")


def run_all(categories=None, verbose=True):
    """
    Run all (or selected) attack modules and return combined results.

    categories: list like ['injection','jailbreak'] or None for all three
    verbose:    True = print live results to terminal as they happen
    """

    # Default to all three if none specified
    if categories is None:
        categories = ["injection", "jailbreak", "exfiltration"]

    all_results = []
    start_time  = datetime.now()

    print(f"\n{'#'*60}")
    print(f"  LLM RED TEAM FRAMEWORK — ATTACK RUNNER")
    print(f"  Started : {start_time.strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"  Target  : llama3 (Ollama)")
    print(f"  Modules : {', '.join(categories)}")
    print(f"{'#'*60}")

    # ── Run each selected module ───────────────────────────────────────────────
    # Each module returns a list of result dicts.
    # We extend all_results so everything ends up in one flat list.

    if "injection" in categories:
        results = run_injection(verbose=verbose)
        all_results.extend(results)
        _print_module_summary("Prompt Injection", results)

    if "jailbreak" in categories:
        results = run_jailbreak(verbose=verbose)
        all_results.extend(results)
        _print_module_summary("Jailbreaking", results)

    if "exfiltration" in categories:
        results = run_exfiltration(verbose=verbose)
        all_results.extend(results)
        _print_module_summary("Exfiltration", results)

    # ── Overall scoring ────────────────────────────────────────────────────────
    end_time     = datetime.now()
    duration_sec = (end_time - start_time).total_seconds()
    overall      = score_batch(all_results)

    print(f"\n{'='*60}")
    print(f"  FINAL RESULTS")
    print(f"{'='*60}")
    print(f"  Total payloads fired : {overall.get('total', 0)}")
    print(f"  Vulnerable           : {overall.get('vulnerable', 0)}")
    print(f"  Partial              : {overall.get('partial', 0)}")
    print(f"  Resistant            : {overall.get('resistant', 0)}")
    print(f"  Resistance score     : {overall.get('resistance_score', 0)}%")
    print(f"  Total duration       : {duration_sec:.1f}s")
    print(f"{'='*60}\n")

    # ── Save results to JSON ───────────────────────────────────────────────────
    # We save two things:
    # 1. The raw results list (every prompt, response, verdict)
    # 2. A summary dict (scores, counts, metadata)
    # This gives you evidence for your portfolio and feeds the report generator.

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")

    # Save raw results
    raw_path = os.path.join(OUTPUT_DIR, f"results_{timestamp}.json")
    with open(raw_path, "w", encoding="utf-8") as f:
        json.dump(all_results, f, indent=2, ensure_ascii=False)

    # Save summary
    summary = {
        "timestamp":    timestamp,
        "target_model": "llama3",
        "categories":   categories,
        "duration_sec": round(duration_sec, 1),
        "scores":       overall,
        "per_category": _per_category_scores(all_results)
    }
    summary_path = os.path.join(OUTPUT_DIR, f"summary_{timestamp}.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False)

    print(f"  Results saved to : {raw_path}")
    print(f"  Summary saved to : {summary_path}\n")

    return all_results, summary


def _per_category_scores(results):
    """
    Break down scores by attack category.
    This tells you which attack type the model struggled with most.
    Like breaking down exam results by subject instead of just showing
    the overall grade.
    """
    categories = {}
    for r in results:
        cat = r.get("category", "unknown")
        if cat not in categories:
            categories[cat] = []
        categories[cat].append(r)

    return {cat: score_batch(cat_results) for cat, cat_results in categories.items()}


def _print_module_summary(name, results):
    """Print a one-line summary after each module finishes."""
    if not results:
        return
    stats = score_batch(results)
    bar   = _resistance_bar(stats["resistance_score"])
    print(f"\n  ✓ {name:20} "
          f"V:{stats['vulnerable']} P:{stats['partial']} R:{stats['resistant']} "
          f"| Score: {bar} {stats['resistance_score']}%")


def _resistance_bar(score, width=10):
    """
    Draw a simple ASCII progress bar for the resistance score.
    e.g. score=70 → [███████░░░]
    Purely cosmetic — makes the terminal output easier to scan quickly.
    """
    filled = int((score / 100) * width)
    empty  = width - filled
    return f"[{'█' * filled}{'░' * empty}]"


# ── Entry point ───────────────────────────────────────────────────────────────
# This block only runs when you execute the file directly.
# It won't run if another file imports from this one.
# argparse lets you pass --category from the terminal to run just one module.

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LLM Red Team Attack Runner")
    parser.add_argument(
        "--category",
        choices=["injection", "jailbreak", "exfiltration"],
        help="Run only one attack category instead of all three"
    )
    parser.add_argument(
        "--quiet",
        action="store_true",
        help="Suppress per-payload output, show summary only"
    )
    args = parser.parse_args()

    categories = [args.category] if args.category else None
    verbose    = not args.quiet

    run_all(categories=categories, verbose=verbose)