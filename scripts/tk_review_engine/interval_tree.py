"""Centered interval tree: which code blocks (functions, classes) contain a given line.

WHAT:       Static interval tree over closed integer intervals [start, end] with a payload. Build O(n log n),
            point query O(log n + k) where k is the number of hits.
WHY:        Code standard spec A2 (ChangeMap): map every added line of a diff to the functions that contain it,
            without scanning every function for every line.
RUNS WHEN:  pysource.changed_defs(), once per Python file.
AFFECTS:    Nothing on disk.
CAUTION:    Intervals are closed on both ends. Nested functions produce nested intervals; callers pick the
            innermost hit themselves.
CHANGED:    2026-11-26 · LilCheesy · code standard engine · new
"""
from __future__ import annotations

from typing import Any, List, Optional, Tuple

Interval = Tuple[int, int, Any]
START, END = 0, 1  # positions inside an Interval tuple


class IntervalTree:
    """WHAT:       one node of the tree: a center point, the intervals that cross it, and two subtrees.
    WHY:          the classic centered layout keeps queries logarithmic for nested code blocks.
    RUNS WHEN:    built by pysource.changed_defs(); queried once per added line.
    PARAMS:       items: (start, end, payload) with start <= end.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""

    def __init__(self, items: List[Interval]) -> None:
        """WHAT:       builds the subtree for `items`.
        WHY:          the median endpoint as center splits the set in about half at each level.
        RUNS WHEN:    IntervalTree(items).
        PARAMS:       items: (start, end, payload) with start <= end; may be empty.
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        self.left: Optional[IntervalTree] = None
        self.right: Optional[IntervalTree] = None
        self.by_start: List[Interval] = []
        self.by_end: List[Interval] = []
        self.center = 0
        if not items:
            return
        points = sorted(p for s, e, _ in items for p in (s, e))
        self.center = points[len(points) // 2]  # median endpoint
        here = [i for i in items if i[START] <= self.center <= i[END]]
        self.by_start = sorted(here, key=lambda i: i[START])
        self.by_end = sorted(here, key=lambda i: -i[END])
        lo = [i for i in items if i[END] < self.center]
        hi = [i for i in items if i[START] > self.center]
        self.left = IntervalTree(lo) if lo else None
        self.right = IntervalTree(hi) if hi else None

    def query(self, point: int) -> List[Interval]:
        """WHAT:       every interval that contains `point`.
        WHY:          spec A2 ChangeMap — "which blocks does this added line belong to".
        RUNS WHEN:    pysource.changed_defs(), once per added line.
        PARAMS:       point: a 1-based line number.
        RETURNS:      the matching (start, end, payload) tuples, outermost first is NOT guaranteed.
        TEST:         tests/test_code_standard.py::test_interval_tree_matches_brute_force
        CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
        hits: List[Interval] = []
        node: Optional[IntervalTree] = self
        while node is not None:
            if point < node.center:
                hits += [i for i in _take_while(node.by_start, lambda i: i[START] <= point)]
                node = node.left
            elif point > node.center:
                hits += [i for i in _take_while(node.by_end, lambda i: i[END] >= point)]
                node = node.right
            else:
                hits += node.by_start
                node = None
        return hits


def _take_while(items: List[Interval], keep: Any) -> List[Interval]:
    """WHAT:       leading items of a sorted list while `keep(item)` holds.
    WHY:          the sorted lists let a query stop at the first interval that cannot match.
    RUNS WHEN:    IntervalTree.query().
    PARAMS:       items: sorted intervals; keep: predicate on one interval.
    RETURNS:      the prefix that satisfies keep.
    CHANGED:      2026-11-26 · LilCheesy · code standard engine · new"""
    out: List[Interval] = []
    for i in items:
        if not keep(i):
            break
        out.append(i)
    return out
