"""Backend program for the primal Meet-LWE hybrid of ludopulles/lattice-estimator. Runs in Sage."""

from math import log2
from pathlib import Path

from ..backend import EstimationError, UnsupportedParameters
from ..installation import backend_path
from ..parameters import Parameters, SparseTernary
from ..protocol import serve
from ..results import AttackEstimate
from .malb import MalbAdapter
from ._source import source_revision


# The primal hybrid with Meet-LWE [HKLS22], on LWE parameters and on Ring-LWE parameters.
# On Ring-LWE the fork guesses on the N rotations X^i s of the secret with one reduced basis.
ATTACKS = {
    "primal-meet": False,
    "rotated-primal-meet": True,
}


def _exact_support_size(module):
    """Evaluate the sign-agnostic support size without the float 2.0**h of the fork.

    The fork computes ceil(binomial(n, h) * RR(2.0**h * fraction)), whose float overflows
    from h = 1024 on. RR(2)**h * RR(fraction) is the same 53-bit value below that, rounded
    once like the float product, and stays finite above it, with the same 53-bit rounding
    of the product. This changes only the module copy that this adapter loaded.
    """
    from sage.all import RR, binomial, ceil

    sparse = module.ND.SparseTernary
    if getattr(sparse, "_rlwe_params_exact_support", False):
        return
    signed = sparse.support_size

    def support_size(self, fraction=1.0):
        if self.ones is None:
            hw = self.hamming_weight
            return ceil(binomial(len(self), hw) * (RR(2)**hw * RR(fraction)))
        return signed(self, fraction)

    sparse.support_size = support_size
    sparse._rlwe_params_exact_support = True


class PullesAdapter:
    """Use the primal Meet-LWE hybrid of a ludopulles/lattice-estimator checkout. Requires Sage."""

    name = "ludopulles/lattice-estimator"

    def __init__(self, path=None, *, attacks=None, cost_model="MATZOV", shape_model="GSA"):
        selected = tuple(ATTACKS) if attacks is None else tuple(attacks)
        if not selected or len(set(selected)) != len(selected) or set(selected) - ATTACKS.keys():
            raise ValueError(f"Select distinct attacks from {tuple(ATTACKS)}.")
        root = backend_path("pulles") if path is None else Path(path).resolve()
        if not (root / "estimator" / "lwe_primal_meet.py").is_file():
            raise ValueError("Run 'rlwe-params setup pulles', "
                             "or pass a ludopulles/lattice-estimator checkout path.")
        # The fork keeps the layout of malb/lattice-estimator, so the malb adapter loads it
        # and provides its reduction cost and shape models.
        self._malb = MalbAdapter(root, cost_model=cost_model, shape_model=shape_model)
        _exact_support_size(self._malb._module)
        revision = source_revision({"adapter": Path(__file__),
                                    "exact": Path(__file__).with_name("_exact.py")}, {})
        self.revision = f"pulles={revision}|estimator={self._malb.revision}"
        import numpy

        self.runtime = {**self._malb.runtime, "numpy": numpy.__version__}
        self.cost_model = cost_model
        self.attacks = tuple(name for name in ATTACKS if name in selected)

    @property
    def configuration(self):
        return self._malb.configuration

    def _native(self, parameters, ring):
        module = self._malb._module
        kind = module.LWE.RingParameters if ring else module.LWE.Parameters
        # The sign-agnostic model of the fork (no fixed number of +1) counts representations
        # and lists independently of the signs, so it applies to every sparse ternary secret of
        # weight h. Its balanced model fails on most parameters at the pinned commit.
        return kind(
            n=parameters.n, q=parameters.q,
            Xs=module.ND.SparseTernary(parameters.secret.h, None, parameters.n),
            Xe=self._malb._distribution(parameters.error, parameters.samples),
            m=self._malb._oo if parameters.samples is None else parameters.samples,
        )

    def _fork(self, native, zeta, beta, hw):
        """The fork's cost at one point, the body of cost_hw in PrimalMeet.cost."""
        from sage.all import RR, ceil, log, sqrt

        lp = self._malb._module.lwe_primal_meet
        p = native.normalize()
        n = p.n - zeta
        d = min(max(beta, ceil(sqrt(n * log(p.q) / log(lp.deltaf(beta))))), p.m + n)
        xi = lp.PrimalUSVP._xi_factor(p.Xs, p.Xe)
        r = lp.simulator_normalize(self._malb._shape)(d, n, p.q, beta, xi=xi, tau=None, dual=True)
        sigma = p.Xe.stddev
        p_adm = RR(lp.mitm_babai_probability(r, sigma, fast=1000))
        meet = lp.PrimalMeet.cost_meet_lwe(p.Xs.split_balanced(zeta, hw)[0], r, sigma, p_adm)
        k = p.ringdeg if type(p) is lp.ModuleLWEParameters else 1
        p_hw = p.Xs.split_probability(zeta, hw)
        if k > 1:
            p_hw = 1.0 - (1.0 - p_hw) ** k
        probability = p_hw * RR(lp.babai_gaussian(r, sigma)) * meet["prob"]
        bkz = RR(lp.costf(self._malb._reduction, beta, d)["rop"])
        return (bkz + k * meet["rop"]) * lp.prob_amplify(0.99, probability)

    def _cost(self, parameters, ring):
        """The fork's cost at the exact minimum of its model, or its own search outside the model.

        For a sparse binary secret the model counts binary representations, which the fork does
        not do, so the model's value is the result.
        """
        from ._exact import EPS_MAX, Meet, covers, minimum, noisy, rounded

        native = self._native(parameters, ring)
        scope = covers(parameters, self.cost_model, self._malb._shape_name)
        if scope is None:
            cost = self._malb._module.LWE.primal_meet(
                native, red_cost_model=self._malb._reduction, red_shape_model=self._malb._shape)
            return self._malb._bits(cost["rop"])
        sigma, binary = scope
        n, k = parameters.n, parameters.n if ring else 1
        bits, point = minimum(Meet(n, log2(parameters.q), parameters.secret.h, sigma, binary, k))
        if point is not None and point["eps"] == EPS_MAX:
            raise EstimationError("The Meet-LWE epsilon reached its scan limit.")
        if point is None or binary or noisy(point, k):
            return rounded(bits)
        rop = self._fork(native, point["zeta"], point["beta"], point["hw"])
        if not abs(log2(rop) - bits) <= 1e-6:
            raise EstimationError(f"The fork gives {log2(rop)} bits at {point}, the model {bits}.")
        return self._malb._bits(rop)

    def supports(self, parameters: Parameters) -> bool:
        if not self._malb.supports(parameters):
            return False
        if parameters.n < 2 or parameters.n & (parameters.n - 1):
            return False
        secret = parameters.secret
        if not isinstance(secret, SparseTernary) or secret.h == 0:
            return False
        # Outside the exact model the fork would count a binary secret as ternary.
        from ._exact import covers

        if (secret.positive == 0 or secret.negative == 0) and covers(
                parameters, self.cost_model, self._malb._shape_name) is None:
            return False
        native = self._native(parameters, ring=False).normalize()
        return isinstance(native.Xs, self._malb._module.ND.SparseTernary)

    def attack(self, parameters: Parameters, name: str) -> AttackEstimate:
        if not self.supports(parameters):
            raise UnsupportedParameters(
                "Primal Meet-LWE requires a power-of-two ring and a nonzero sparse ternary "
                "secret that remains sparse ternary after LWE normalization."
            )
        if name not in self.attacks:
            raise ValueError(f"Attack {name!r} is not selected.")
        try:
            return AttackEstimate(name, self._cost(parameters, ATTACKS[name]))
        except Exception as exc:
            raise EstimationError(f"Primal Meet-LWE attack {name} failed: {exc}") from exc


if __name__ == "__main__":
    serve(PullesAdapter)
