"""Normalized attack costs and their provenance."""

from dataclasses import dataclass, field
from decimal import Decimal
from typing import Mapping, Tuple

from .parameters import Parameters


@dataclass(frozen=True)
class AttackEstimate:
    """Log2 attack cost. Positive infinity denotes no finite modeled cost."""

    attack: str
    security_bits: Decimal

    def __post_init__(self) -> None:
        value = Decimal(str(self.security_bits))
        if not self.attack or value.is_nan() or value < 0:
            raise ValueError("An attack needs a name and a nonnegative cost.")
        object.__setattr__(self, "security_bits", value)


@dataclass(frozen=True)
class Estimate:
    """Completed costs for the listed attacks. configuration excludes their selection.

    cost_model specifies the work metric and classical or quantum convention.
    revision is an immutable source reference, such as a commit or content hash.
    It must identify adapter and estimator source changes, including local edits.
    runtime maps the runtime components that computed the costs to their versions.
    """

    parameters: Parameters
    estimator: str
    revision: str
    cost_model: str
    attacks: Tuple[AttackEstimate, ...]
    configuration: Mapping[str, object] = field(default_factory=dict)
    runtime: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not all(isinstance(value, str) and value.strip()
                   for value in (self.estimator, self.revision, self.cost_model)):
            raise ValueError("Estimator, source revision, and cost model are required.")
        attacks = tuple(self.attacks)
        if not attacks or not all(isinstance(attack, AttackEstimate) for attack in attacks):
            raise ValueError("An estimate needs at least one completed attack.")
        if len({attack.attack for attack in attacks}) != len(attacks):
            raise ValueError("Attack names must be unique within an estimate.")
        object.__setattr__(self, "attacks", attacks)
        object.__setattr__(self, "configuration", dict(self.configuration))
        object.__setattr__(self, "runtime", dict(self.runtime))


@dataclass(frozen=True)
class Evaluation:
    """Comparable backend results and names of inapplicable backends.

    complete is False when evaluation stopped at the first attack below a
    target. security_bits is then only an upper bound on the minimum.
    """

    estimates: Tuple[Estimate, ...]
    unsupported: Tuple[str, ...] = ()
    complete: bool = True

    def __post_init__(self) -> None:
        estimates = tuple(self.estimates)
        if not estimates:
            raise ValueError("An evaluation needs at least one estimate.")
        if any(e.parameters != estimates[0].parameters or
               e.cost_model != estimates[0].cost_model for e in estimates):
            raise ValueError("Estimates must share parameters and a cost model.")
        object.__setattr__(self, "estimates", estimates)
        object.__setattr__(self, "unsupported", tuple(self.unsupported))

    @property
    def security_bits(self) -> Decimal:
        return min(attack.security_bits for estimate in self.estimates
                   for attack in estimate.attacks)
