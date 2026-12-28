from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from typing import TYPE_CHECKING, Literal

if TYPE_CHECKING:
    from collections.abc import Iterable, Iterator
    from collections.abc import Set as AbstractSet

    from roughly.ecosystem import VerifiedResponse

type Policy = Literal["direct-only", "least-keys", "least-operators"]
type Pair[T] = tuple[T, T]
type Candidate = frozenset[str]
type SearchState = tuple[Candidate, tuple[Pair[str], ...]]


@dataclass(frozen=True)
class Verdict:
    targets: Candidate
    unresolved: int = 0
    candidates: tuple[Candidate, ...] = ()


def contradictions(responses: Iterable[VerifiedResponse]) -> set[Pair[bytes]]:
    """Find the key pairs in one report that signed causally inconsistent times."""
    pairs: set[Pair[bytes]] = set()
    greatest_lower_bounds: dict[bytes, int] = {}
    for key, response in responses:
        lower, upper = response.time_bounds_us()
        # The greatest earlier lower bound from each key suffices for that pair.
        pairs.update(
            (earlier, key) if earlier <= key else (key, earlier)
            for earlier, bound in greatest_lower_bounds.items()
            if bound > upper
        )
        greatest_lower_bounds[key] = max(greatest_lower_bounds.get(key, lower), lower)
    return pairs


def _branches(chosen: Candidate, uncovered: tuple[Pair[str], ...]) -> Iterator[SearchState]:
    # Every explanation must include at least one endpoint of this pair.
    for endpoint in uncovered[0]:
        yield chosen | {endpoint}, tuple(pair for pair in uncovered if endpoint not in pair)


def _cover_lower_bound(uncovered: tuple[Pair[str], ...]) -> int:
    # Each pair in this greedy matching needs a distinct member of the cover.
    matched: set[str] = set()
    for left, right in uncovered:
        if left not in matched and right not in matched:
            matched.update((left, right))
    return len(matched) // 2


def _components(uncovered: tuple[Pair[str], ...]) -> Iterator[tuple[Pair[str], ...]]:
    edges_by_endpoint: dict[str, list[Pair[str]]] = defaultdict(list)
    for pair in uncovered:
        for endpoint in pair:
            edges_by_endpoint[endpoint].append(pair)

    while edges_by_endpoint:
        pending = [next(iter(edges_by_endpoint))]
        component: set[Pair[str]] = set()
        while pending:
            for pair in edges_by_endpoint.pop(pending.pop(), ()):
                component.add(pair)
                pending.extend(pair)
        yield tuple(component)


def _unique_minimum(uncovered: tuple[Pair[str], ...]) -> Candidate:
    best: Candidate | None = None
    tied = False
    pending: list[SearchState] = [(frozenset(), uncovered)]
    while pending:
        chosen, remaining = pending.pop()
        if not remaining:
            if best is None or len(chosen) < len(best):
                best, tied = chosen, False
            elif len(chosen) == len(best) and chosen != best:
                tied = True
            continue

        lower_bound = len(chosen) + _cover_lower_bound(remaining)
        if best is None or lower_bound < len(best) or (lower_bound == len(best) and not tied):
            pending.extend(_branches(chosen, remaining))

    return frozenset() if tied or best is None else best


def _minimal_covers(forced: Candidate, uncovered: tuple[Pair[str], ...]) -> tuple[Candidate, ...]:
    candidates: list[Candidate] = []
    seen: set[Candidate] = set()
    pending = [(forced, uncovered)]
    while pending:
        chosen, remaining = pending.pop()
        if chosen in seen:
            continue
        seen.add(chosen)
        if remaining:
            pending.extend(_branches(chosen, remaining))
            continue

        # A non-forced member is necessary if it alone covers some pair.
        necessary = {
            left if left in chosen else right
            for left, right in uncovered
            if (left in chosen) != (right in chosen)
        }
        if chosen == forced | necessary:
            candidates.append(chosen)

    return tuple(sorted(candidates, key=lambda candidate: (len(candidate), sorted(candidate))))


def decide(
    policy: Policy,
    pairs: AbstractSet[Pair[str]],
    *,
    show_candidates: bool,
) -> Verdict:
    """Apply a verdict rule to contradictions in the selected identity domain."""
    forced = frozenset(left for left, right in pairs if left == right)
    uncovered = tuple(pair for pair in pairs if forced.isdisjoint(pair))
    candidates = _minimal_covers(forced, uncovered) if show_candidates else ()

    if policy == "direct-only":
        return Verdict(forced, unresolved=len(uncovered), candidates=candidates)

    if candidates:
        best = candidates[0]
        unique = len(candidates) == 1 or len(best) < len(candidates[1])
        if unique:
            return Verdict(best, candidates=candidates)
        return Verdict(frozenset(), unresolved=len(uncovered), candidates=candidates)

    targets = forced
    # Independent components have independent minima. A tie in any one ties the verdict.
    for component in _components(uncovered):
        best = _unique_minimum(component)
        if not best:
            return Verdict(frozenset(), unresolved=len(uncovered))
        targets |= best
    return Verdict(targets)
