"""Immutable-at-rest manual review snapshot; the operator pin stays private."""

from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, replace
from datetime import datetime
from functools import cache
from ipaddress import IPv4Address, IPv6Address, ip_address
from itertools import chain
from typing import Annotated, Literal

from c2hunter_analysis.behavior_discovery import (
    MAX_INPUT_FLOWS,
    MAX_PEERS,
    MIN_COHORT_PEERS,
    MIN_RECORDS,
)
from pydantic import AfterValidator, BaseModel, ConfigDict, Field


def _peer(value: str) -> str:
    if "%" in value or str(ip_address(value)) != value:
        raise ValueError("REVIEW_INVALID")
    return value


Peer = Annotated[str, Field(max_length=39), AfterValidator(_peer)]
Score = Annotated[int, Field(ge=0, le=100)]
Count = Annotated[int, Field(ge=0, le=256)]
RowCount = Annotated[int, Field(ge=0, le=8192)]
Stamp = Annotated[str, Field(pattern=r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d{6})?Z$")]
WarningCode = Annotated[str, Field(pattern=r"^[A-Z][A-Z0-9_]{0,63}$")]
_MAX_INDICATORS = 2048


class _Closed(BaseModel):
    model_config = ConfigDict(strict=True, extra="forbid", frozen=True)


class ReviewSnapshot(_Closed):
    state: Literal["READY", "MISSING", "EXPIRED", "FUTURE"]
    revision: Annotated[str, Field(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")] | None
    approved_at: Stamp | None
    expires_at: Stamp | None
    outside_count: RowCount

    def check(self, reviewed_at: datetime, pin: str | None) -> None:
        if self.state != "READY" and self.outside_count:
            raise ValueError("REVIEW_INVALID")
        identity = (self.revision, self.approved_at, self.expires_at, pin)
        if self.state == "MISSING":
            if any(identity):
                raise ValueError("REVIEW_INVALID")
            return
        if not self.approved_at or not self.expires_at or not self.revision or not pin:
            raise ValueError("REVIEW_INVALID")
        start = datetime.fromisoformat(self.approved_at)
        end = datetime.fromisoformat(self.expires_at)
        state = "FUTURE" if reviewed_at < start else "EXPIRED" if reviewed_at >= end else "READY"
        if start >= end or self.state != state:
            raise ValueError("REVIEW_INVALID")


class ReviewArm(_Closed):
    name: Literal["RULE", "BEHAVIOR", "IOC", "COMBINED"]
    pool: Count
    selected: list[Peer] = Field(max_length=5)
    gained: list[Peer] = Field(max_length=5)
    displaced: list[Peer] = Field(max_length=5)

    def check(self, rules: list[str], pool: int) -> None:
        if (
            self.pool != pool
            or len(self.selected) != min(pool, 5)
            or len(set(self.selected)) != len(self.selected)
            or self.gained != [peer for peer in self.selected if peer not in rules]
            or self.displaced != [peer for peer in rules if peer not in self.selected]
        ):
            raise ValueError("REVIEW_INVALID")

    def check_discovery(self, rules: ReviewArm, additions: list[str]) -> list[str]:
        self.check(rules.selected, rules.pool + len(additions))
        reserved = additions[:2]
        if self.selected[: len(reserved)] != reserved:
            raise ValueError("REVIEW_INVALID")
        # Outside the reservation every new peer has a zero rule score and
        # uses its canonical spelling for the selector's tie break.
        ranked = self.gained[len(reserved) :]
        if ranked != sorted(additions[len(reserved) :])[: len(ranked)]:
            raise ValueError("REVIEW_INVALID")
        # Additions can interleave with zero-score rules but cannot skip a
        # higher-ranked rule. Its private address spelling is not public.
        retained = [peer for peer in self.selected if peer in rules.selected]
        if retained != rules.selected[: len(retained)]:
            raise ValueError("REVIEW_INVALID")
        return reserved


class ReviewItem(_Closed):
    peer: Peer
    rule_score: Score | None
    behavior_score: Score | None
    timing: bool
    kinds: list[Literal["CERT_SHA256", "DOMAIN", "IP"]] = Field(max_length=3)
    distinct: int = Field(ge=0, le=_MAX_INDICATORS)
    priority: Literal["BOTH", "IOC", "BEHAVIOR"]
    reason: Literal["DISCOVERY_RESERVED", "RANKED", "BUDGET_LIMIT"]

    def evidence_order(self) -> tuple[int, int, str]:
        tier = ("BOTH", "IOC", "BEHAVIOR").index(self.priority)
        return tier, -(self.behavior_score or 0), self.peer

    def label_count(self) -> int:
        return self.distinct - int("IP" in self.kinds)

    def minimum_hit_rows(self) -> int:
        # A peer's IP can match on the same row as a label. Domains are
        # outbound and certificates inbound, so no row can supply two labels.
        if not self.kinds:
            return 0
        return max(1, self.label_count())

    def minimum_labels(self, kind: Literal["DOMAIN", "CERT_SHA256"]) -> int:
        if kind not in self.kinds:
            return 0
        if "DOMAIN" in self.kinds and "CERT_SHA256" in self.kinds:
            return 1  # The split between the two kinds is not public.
        return self.label_count()

    def check(self, ready: bool, selected: list[str]) -> None:
        behavior = self.behavior_score is not None
        if (
            behavior != (self.priority in {"BOTH", "BEHAVIOR"})
            or bool(self.kinds) != (self.priority in {"BOTH", "IOC"})
            or (self.timing and not behavior)
            or self.kinds != sorted(set(self.kinds))
            or self.distinct < len(self.kinds)
            or (self.kinds == ["IP"] and self.distinct != 1)
            or bool(self.kinds) != bool(self.distinct)
            or (self.kinds and not ready)
            or (self.peer in selected) != (self.reason != "BUDGET_LIMIT")
            or (self.reason == "DISCOVERY_RESERVED" and self.rule_score is not None)
        ):
            raise ValueError("REVIEW_INVALID")


def _hextets(field: str, bound: str | None) -> Iterator[str]:
    # Lowercase is greatest. An uppercase letter can improve feasibility only
    # while matching the bound; after the last such letter maximize the rest.
    digits = field.lstrip("0") or "0"
    for width in range(len(digits), 5):
        word = digits.zfill(width)
        yield word
        if bound is not None:
            for i, (digit, other) in enumerate(zip(word, bound, strict=False)):
                if digit.isalpha():
                    yield bound[:i] + digit.upper() + word[i + 1 :]
                if digit != other.lower():
                    break


def _rule_literal(peer: str, before: str | None) -> str | None:
    """Greatest original spelling strictly below the next tied key, if any."""
    if ":" not in peer:
        return peer if before is None or peer < before else None
    # The display form of a mapped address can end in dotted decimal even
    # when expanded. Always offer all eight hextets as well as the dotted tail.
    packed = IPv6Address(peer).packed
    fields = packed.hex(":", 2).split(":")
    dotted = str(IPv4Address(packed[-4:]))

    def steps(i: int, compressed: bool, bound: str | None) -> Iterator[tuple[str, int, bool]]:
        for word in _hextets(fields[i], bound):
            yield word + (":" if i < 7 else ""), i + 1, compressed
        if i == 6:
            yield dotted, 8, compressed
        if not compressed:
            for end in range(i, 8):
                if fields[end] != "0000":
                    break
                # A preceding hextet already emitted its separator.
                yield ":" if i else "::", end + 1, True

    # Only a matching prefix keeps a bound. All smaller prefixes share the
    # same unrestricted suffix at each field, never a product of spellings.
    @cache
    def best(i: int, compressed: bool, bound: str | None) -> str | None:
        if i == 8:
            return ""
        choices = []
        for prefix, end, used in steps(i, compressed, bound):
            if bound is not None and prefix >= bound:
                continue
            rest = bound[len(prefix) :] if bound and bound.startswith(prefix) else None
            suffix = best(end, used, rest)
            if suffix is not None:
                choices.append(prefix + suffix)
        return max(choices, default=None)

    return best(0, False, before)


def _last_rule_rank(peer: str, fixed: int | None, cutoff: tuple[int, str]) -> tuple[int, str]:
    minimum = max(0, -cutoff[0])
    # A hidden rule only needs one extra point if no spelling wins the tie.
    for score in (minimum, minimum + 1) if fixed is None else (fixed,):
        if minimum <= score <= 100:
            key = _rule_literal(peer, cutoff[1] if -score == cutoff[0] else None)
            if key is not None:
                return -score, key
    raise ValueError("REVIEW_INVALID")


def _cohort_size(winners: int, *, qualified: bool = False) -> int:
    return max(MIN_COHORT_PEERS, winners) if winners or qualified else 0


def _requires_cohort(warnings: list[str]) -> bool:
    # Feature checks follow qualification. The two profile warnings are
    # earlier, but would carry a service warning if their cohort were small.
    if "INSUFFICIENT_FEATURE_COHORT" in warnings:
        return True
    return "INSUFFICIENT_SERVICE_COHORT" not in warnings and (
        "CAPTURE_CLOCK_UNOBSERVED" in warnings or "INSUFFICIENT_DISTINCT_TIMESTAMPS" in warnings
    )


def _profile_budget(cohort: int, timed: int, codes: set[str]) -> _ProfileBudget:
    """Bound qualifying profiles separately from below-threshold streams."""
    separate = int("INSUFFICIENT_SERVICE_COHORT" in codes)
    aggregate = "AGGREGATED_FLOW_TIMING_UNAVAILABLE" in codes
    deficient = "INSUFFICIENT_DISTINCT_TIMESTAMPS" in codes
    feature_gap = "INSUFFICIENT_FEATURE_COHORT" in codes
    # Baselines precede scoring, even when quality vetoes recurrence. Without
    # a feature gap a known qualifying group has a measured packet baseline;
    # any aggregate is then confined to a separate small service.
    measured = _cohort_size(timed, qualified=bool(cohort) and not feature_gap)
    if not deficient and (not aggregate or not feature_gap):
        measured = cohort
    # Neither warning can come from a measured profile. A below-threshold
    # service can be the very same stream that triggered a profile warning.
    packets = measured + int(deficient)
    profiles = max(
        cohort + separate,
        packets + int(aggregate),
        int("CAPTURE_CLOCK_UNOBSERVED" in codes),
    )
    if aggregate and not separate:
        # Multistream ranking flags every small service. A qualifying aggregate
        # service always lacks a recurrence baseline, even when no profile wins.
        if not feature_gap:
            raise ValueError("REVIEW_INVALID")
        # Any proven packet service must qualify independently of aggregates.
        profiles = max(profiles, MIN_COHORT_PEERS + _cohort_size(packets))
    dual = aggregate and not separate and bool(packets)
    return _ProfileBudget(cohort, measured, profiles, separate, aggregate, dual, deficient)


def _profile_alternatives(cohort: int, timed: int, codes: set[str]) -> tuple[_ProfileBudget, ...]:
    budget = _profile_budget(cohort, timed, codes)
    if not (
        timed
        and budget.aggregate
        and budget.separate
        and not budget.deficient
        and "INSUFFICIENT_FEATURE_COHORT" in codes
    ):
        return (budget,)

    # If the aggregate is confined to a small service, every winner must
    # be a measured packet. Otherwise both services qualify independently
    # and the small service is additional to their distinct peer sets.
    qualified = max(cohort, budget.measured + MIN_COHORT_PEERS)
    return (
        replace(budget, measured=cohort),
        replace(budget, total=qualified + budget.separate, dual=True),
    )


type _Coverage = dict[tuple[int, int], int]


def _cover_peer(
    costs: _Coverage,
    demand: int,
    base: int,
    ticks: int,
    references: int,
    spare: int,
    extra_credit: int,
) -> _Coverage:
    """Minimum residual rows by (distinct references used, nonwinner profiles used)."""
    result: _Coverage = {}
    for (used, paid), cost in costs.items():
        for ref in (0, 1) if used < references else (0,):
            # A reference may be the winning stream itself. An IOC-only or
            # neutral peer has no winner, so its reference costs a spare slot.
            first = paid + (ref if base == 0 else 0)
            residual = demand - (ticks if ref else base)
            for slots in range(first, spare + 1):
                key = used + ref, slots
                total = cost + max(0, residual)
                result[key] = min(result.get(key, total), total)
                if residual <= 0:
                    break
                # Extra profiles can repeat this peer but cannot span peers.
                residual -= extra_credit
    return result


type _DualCoverage = dict[tuple[int, int, int], int]


def _cover_dual_peer(
    costs: _DualCoverage, demand: int, ticks: int, *, timed: bool, winner: bool, small: bool
) -> _DualCoverage:
    """Spend at most one position in each distinct set on this peer."""
    result: _DualCoverage = {}
    for (packets, aggregates, extras), cost in costs.items():
        # A timing winner already has its packet position. A separate stream
        # can repeat even that peer without replacing a measured sample.
        for packet in range(1 + min(packets, int(not timed))):
            for aggregate in range(1 + min(aggregates, 1)):
                for extra in range(1 + extras):
                    remaining = packets - packet, aggregates - aggregate, extras - extra
                    credit = (int(timed) + packet) * ticks + (aggregate + extra) * MIN_RECORDS
                    # Unlike a deficient packet, a small service can supply
                    # labels but cannot replace a winner's own profile.
                    assigned = timed or packet or aggregate or (extra and not small)
                    floor = MIN_RECORDS if winner and not assigned else 0
                    total = cost + max(floor, demand - credit)
                    result[remaining] = min(result.get(remaining, total), total)
    return result


@dataclass(frozen=True, slots=True)
class _ProfileBudget:
    cohort: int
    measured: int
    total: int
    separate: int
    aggregate: bool
    dual: bool
    deficient: bool

    @property
    def measured_extra(self) -> int:
        # A small measured service can repeat a peer but is not a reference.
        return self.separate if not self.aggregate and not self.deficient else 0

    def uncovered(
        self, timed: list[int], untimed: list[int], optional: list[int], ticks: int
    ) -> int:
        residual = self._population_residual(timed, untimed, optional, ticks)
        if not self.dual:
            return residual

        # Both services have to qualify, but their peer sets can overlap.
        # Only the flexible positions (at most a cohort per service and one
        # extra stream) enter the state, independent of the winner count.
        packet_peers = max(MIN_COHORT_PEERS, len(timed))
        extra = self.separate or int(bool(timed) and self.deficient)
        slots = packet_peers - len(timed), MIN_COHORT_PEERS, extra
        costs: _DualCoverage = {slots: (packet_peers + MIN_COHORT_PEERS + extra) * MIN_RECORDS}
        for group, fixed, winner in (
            (timed, True, True),
            (untimed, False, True),
            (optional, False, False),
        ):
            for demand in group:
                costs = _cover_dual_peer(
                    costs, demand, ticks, timed=fixed, winner=winner, small=bool(self.separate)
                )
        # Compare bounds on the same rows; the caller already pays total profiles.
        return max(residual, costs[0, 0, 0] - self.total * MIN_RECORDS)

    def _population_residual(
        self, timed: list[int], untimed: list[int], optional: list[int], ticks: int
    ) -> int:
        # If every qualifying position is measured and there is no surplus,
        # every winner must use one. Wide windows give equal credits anyway.
        distinct = self.measured
        if ticks == MIN_RECORDS or self.measured == self.cohort == self.total - self.separate:
            distinct = self.cohort
            timed, untimed = timed + untimed, []
        references = distinct - len(timed)
        spare = self.total - len(timed) - len(untimed)
        extra_credit = ticks if self.measured_extra else MIN_RECORDS

        # Keep the cheapest assignment per pair of counts, not a greedy choice
        # of the largest demands for short references. At most one cohort of
        # references is flexible. A second cohort adds at most one service
        # minimum plus a deficient packet. Keep separate profiles off references.
        costs: _Coverage = {(0, 0): 0}
        for group, base, limit in (
            (timed, ticks, 0),
            (optional, 0, min(references, spare - self.separate)),
            (untimed, MIN_RECORDS, references),
        ):
            for demand in group:
                costs = _cover_peer(costs, demand, base, ticks, limit, spare, extra_credit)
        return min(cost for (used, _), cost in costs.items() if used == references)


class _Summary(_Closed):
    version: Literal["manual-review-v1"]
    job_id: str = Field(min_length=1, max_length=200)
    reviewed_at: Stamp
    manual_only: Literal[True]
    history: Literal["NOT_EVALUATED"]
    external_ti: Literal["NOT_QUERIED"]
    budget: Literal[5]
    total: Count
    selected_count: int = Field(ge=0, le=5)
    omitted_count: Count
    observation_count: RowCount
    excluded_peers: Count
    snapshot: ReviewSnapshot
    warnings: list[WarningCode] = Field(max_length=32)
    arms: list[ReviewArm] = Field(min_length=4, max_length=4)


class ReviewPage(_Summary):
    page: int = Field(ge=1, le=13)
    page_size: Literal[20]
    items: list[ReviewItem] = Field(max_length=20)


class ReviewDocument(_Summary):
    pin: Annotated[str, Field(pattern=r"^[a-f0-9]{64}$")] | None
    items: list[ReviewItem] = Field(max_length=256)

    def _check_arms(self) -> None:
        if [a.name for a in self.arms] != ["RULE", "BEHAVIOR", "IOC", "COMBINED"]:
            raise ValueError("REVIEW_INVALID")
        rules = self.arms[0]
        extra = [row for row in self.items if row.rule_score is None]
        if any(row.peer in rules.selected for row in extra):
            raise ValueError("REVIEW_INVALID")
        rules.check(rules.selected, rules.pool)
        self._check_reservations(extra)
        self._check_pool(self.arms[-1].pool)

    def _check_reservations(self, extra: list[ReviewItem]) -> None:
        # Only rule-free peers compete for reservations, across both partitions.
        rules, behavior, ioc, combined = self.arms
        anomalies = [row for row in extra if row.behavior_score is not None]
        anomalies.sort(key=lambda row: (-(row.behavior_score or 0), row.peer))
        extra.sort(key=ReviewItem.evidence_order)
        marked = [row.peer for row in self.items if row.reason == "DISCOVERY_RESERVED"]
        rankings = []
        for arm, additions in (
            (behavior, [row.peer for row in anomalies]),
            (ioc, sorted(row.peer for row in extra if row.kinds)),
            (combined, [row.peer for row in extra]),
        ):
            reserved = arm.check_discovery(rules, additions)
            if arm is combined and reserved != marked:
                raise ValueError("REVIEW_INVALID")
            start = len(reserved)
            rankings.append((arm.selected[start:], set(additions[start:])))
        self._check_ranked_scores(rules.selected, rankings)

    def _check_ranked_scores(
        self, selected: list[str], rankings: list[tuple[list[str], set[str]]]
    ) -> None:
        fixed = {row.peer: row.rule_score for row in self.items if row.rule_score is not None}
        rules = set(selected) | fixed.keys()
        beaten: dict[str, set[str]] = {}
        for ranked, additions in [(selected, set()), *rankings]:
            # Compare each ranked winner with every later pick and eligible omission.
            remaining = rules | additions
            for peer in ranked:
                remaining.remove(peer)
                beaten.setdefault(peer, set()).update(remaining)

        # All arms retain RULE order. Solve omissions then the prefix backwards:
        # the latest feasible (-score, literal) leaves every predecessor maximum
        # room. Additions are fixed on both sides of each shared constraint.
        ranks = {row.peer: (0, row.peer) for row in self.items if row.rule_score is None}

        def cutoff(peer: str) -> tuple[int, str]:
            # The empty cutoff sorts after every legal rank, even score zero.
            return min((ranks[p] for p in beaten.get(peer, ())), default=(1, ""))

        for peer in chain(rules.difference(selected), reversed(selected)):
            ranks[peer] = _last_rule_rank(peer, fixed.get(peer), cutoff(peer))
        if any(ranks[peer] >= cutoff(peer) for peer in beaten.keys() - rules):
            raise ValueError("REVIEW_INVALID")

    def _check_pool(self, size: int) -> None:
        # Rule-only peers have no item. Count each once across all arms, without
        # assuming that the selected rules enumerate the whole rule pool.
        visible = {row.peer for row in self.items}
        visible.update(peer for arm in self.arms for peer in arm.selected)
        behavior = sum(row.behavior_score is not None for row in self.items)
        cohort = _cohort_size(behavior, qualified=_requires_cohort(self.warnings))
        # Even a neutral observation has an authorized peer.
        authorized = max(size, cohort, int(self.observation_count > 0))
        minimum_excluded = int("TRUSTED_PEERS_EXCLUDED" in self.warnings)
        if (
            len(visible) > size
            or not minimum_excluded <= self.excluded_peers <= MAX_PEERS - authorized
        ):
            raise ValueError("REVIEW_INVALID")
        self._check_raw_rows()
        self._check_observations(authorized, cohort)

    def _check_raw_rows(self) -> None:
        # Each fully excluded peer cost a row. A suppressed row can be one
        # of those rows, or belong to a peer that still has observations.
        suppressed = int("SUPPRESSED_CONTROL_OR_RETRY_ROWS" in self.warnings)
        if self.observation_count + self.excluded_peers < suppressed:
            raise ValueError("REVIEW_INVALID")
        if self.observation_count + max(self.excluded_peers, suppressed) > MAX_INPUT_FLOWS:
            raise ValueError("REVIEW_INVALID")

    def _profile_ticks(self, measured: int) -> int | None:
        approved = self.snapshot.approved_at
        if not measured or self.snapshot.state != "READY" or approved is None:
            return MIN_RECORDS
        # Each measured peer needs distinct outbound datetimes. Only the
        # inclusive microsecond ticks can be shared across peers, not rows.
        span = datetime.fromisoformat(self.reviewed_at) - datetime.fromisoformat(approved)
        ticks = min(MIN_RECORDS, 1 + span // datetime.resolution)
        if self.snapshot.outside_count < measured * (MIN_RECORDS - ticks):
            return None
        return ticks

    def _minimum_stream_rows(self, authorized: int, cohort: int) -> int:
        codes = set(self.warnings)
        # Common services are rejected before sample counting. They can match
        # an IP, but never a direct label or a non-common stream.
        common = int("COMMON_SERVICES_EXCLUDED" in codes)
        # A short stream can supply any remaining row, even a certificate
        # from an inbound-only stream. It cannot supply a profile sample.
        short = int("INSUFFICIENT_STREAM_SAMPLES" in codes)
        certificates, timed, untimed, optional = self._profile_demands(authorized, common)
        minima = []
        for budget in _profile_alternatives(cohort, len(timed), codes):
            # Row and time bounds must describe the same population.
            ticks = self._profile_ticks(budget.measured + budget.measured_extra)
            if ticks is not None:
                uncovered = certificates + budget.uncovered(timed, untimed, optional, ticks)
                minima.append(budget.total * MIN_RECORDS + max(uncovered, short))
        if not minima:
            raise ValueError("REVIEW_INVALID")
        return common + min(minima)

    def _profile_demands(
        self, authorized: int, common: int
    ) -> tuple[int, list[int], list[int], list[int]]:
        """Separate inbound costs from per-peer demands shared by all alternatives."""
        domain_capacity = self._domain_capacity()
        unlabeled = authorized - len(self.items)
        certificates = 0
        timed = []
        untimed = []
        optional = []
        for row in self.items:
            # Even in a mixed hit, labels beyond the domain capacity must be certs.
            labels = row.label_count()
            inbound = max(row.minimum_labels("CERT_SHA256"), labels - domain_capacity)
            certificates += inbound
            if row.timing:
                timed.append(labels - inbound)
            elif row.behavior_score is not None:
                untimed.append(labels - inbound)
            elif labels:
                optional.append(labels - inbound)
            else:
                unlabeled += 1

        # A common row can account for one IP-only, rule-only or neutral peer.
        optional.extend(int(i >= common) for i in range(unlabeled))
        return certificates, timed, untimed, optional

    def _check_observations(self, authorized: int, cohort: int) -> None:
        streams = self._minimum_stream_rows(authorized, cohort)
        # Only IOC matches must be in-window; the other rows may be outside.
        hits = sum(row.minimum_hit_rows() for row in self.items)
        if max(streams, hits + self.snapshot.outside_count) > self.observation_count:
            raise ValueError("REVIEW_INVALID")

    def _domain_capacity(self) -> int:
        # Each IP is unique. Different peers may share all their label keys,
        # but no domain key can double as a certificate (or vice versa).
        ips = sum("IP" in row.kinds for row in self.items)
        labels = max((row.label_count() for row in self.items), default=0)
        domains = max((row.minimum_labels("DOMAIN") for row in self.items), default=0)
        certs = max((row.minimum_labels("CERT_SHA256") for row in self.items), default=0)
        if ips + max(labels, domains + certs) > _MAX_INDICATORS:
            raise ValueError("REVIEW_INVALID")
        return _MAX_INDICATORS - ips - certs

    def _check_warnings(self) -> None:
        codes = set(self.warnings)
        if self.warnings != sorted(codes) or "PRODUCER_COMPLETENESS_UNKNOWN" not in codes:
            raise ValueError("REVIEW_INVALID")
        if codes & {"SOURCE_PARTIAL", "CAPTURE_CLOCK_UNCERTAINTY"} and any(
            row.timing for row in self.items
        ):
            raise ValueError("REVIEW_INVALID")
        if "PCAP_ORIGINAL_UNAVAILABLE" in codes and any(
            kind != "IP" for row in self.items for kind in row.kinds
        ):
            raise ValueError("REVIEW_INVALID")

    def check(self) -> None:
        self.snapshot.check(datetime.fromisoformat(self.reviewed_at), self.pin)
        selected = self.arms[-1].selected
        if (
            self.total != len(self.items)
            or self.total != len({row.peer for row in self.items})
            or self.total != self.selected_count + self.omitted_count
            or any(
                (row.peer in selected) != (i < self.selected_count)
                for i, row in enumerate(self.items)
            )
        ):
            raise ValueError("REVIEW_INVALID")
        for row in self.items:
            row.check(self.snapshot.state == "READY", selected)
        self._check_arms()
        self._check_warnings()
        # Selection partitions the evidence, but does not reorder either side.
        if self.items != sorted(
            self.items, key=lambda row: (row.reason == "BUDGET_LIMIT", row.evidence_order())
        ):
            raise ValueError("REVIEW_INVALID")

    def page(self, number: int) -> ReviewPage:
        start = (number - 1) * 20
        return ReviewPage.model_validate(
            dict(
                self.model_dump(exclude={"pin", "items"}),
                page=number,
                page_size=20,
                items=self.items[start : start + 20],
            )
        )


def decode(data: bytes, job_id: str) -> ReviewDocument:
    if type(data) is not bytes or len(data) > 262144:
        raise ValueError("REVIEW_INVALID")
    document = ReviewDocument.model_validate_json(data)
    if document.job_id != job_id or document.model_dump_json().encode() != data:
        raise ValueError("REVIEW_INVALID")
    document.check()
    return document
