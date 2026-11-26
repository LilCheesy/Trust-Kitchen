"""Trust Kitchen review engine package.

WHAT:       Code standard rules as classes with named algorithms, a fixed decision tree for the verdict, and an
            evidence chain for every finding. Modules: core, config, diff_model, interval_tree, pysource,
            rules_doc, rules_code, rules_text, waivers, decision, engine, report.
WHY:        Code standard spec A0-A12: review results a person can re-check, not a model's opinion.
RUNS WHEN:  Imported by scripts/tk_code_standard.py (CLI) and by the local tests.
AFFECTS:    Nothing on import.
CAUTION:    Standard library only (Python 3.10+); adding a dependency is an owner decision.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
