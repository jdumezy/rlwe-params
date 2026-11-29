from decimal import Decimal
import importlib.util
from itertools import product
from math import exp, inf, log2
import os
import unittest
from unittest.mock import patch

from rlwe_params import (
    DiscreteGaussian, EstimationError, Parameters, SparseTernary, Ternary,
    UnsupportedParameters,
)
from rlwe_params.installation import BACKENDS, backend_path


class ApplicabilityTests(unittest.TestCase):
    def test_default_selection_needs_a_sparse_secret_and_a_power_of_two_ring(self):
        applies = BACKENDS["pulles"].applies
        error = DiscreteGaussian("3.2")
        for secret in (SparseTernary(8, 8), SparseTernary(9, 7), SparseTernary(1024, 1024)):
            with self.subTest(secret=secret):
                self.assertTrue(applies(Parameters(4096, 2**15, secret, error)))
        for parameters in (Parameters(255, 2**15, SparseTernary(8, 8), error),
                           Parameters(256, 2**15, SparseTernary(0, 0), error),
                           Parameters(256, 2**15, Ternary(), error)):
            with self.subTest(parameters=parameters):
                self.assertFalse(applies(parameters))


@unittest.skipUnless(importlib.util.find_spec("scipy"), "Requires SciPy.")
class MeetCountTests(unittest.TestCase):
    def test_representation_counts_match_an_enumeration(self):
        from rlwe_params.adapters._exact import meet_counts

        for binary in (False, True):
            for zeta, hw, eps in ((6, 2, 1), (7, 4, 1), (7, 2, 2), (8, 4, 2)):
                w1 = hw // 2 + eps

                def kind(v):
                    return (v.count(1), v.count(-1)) if binary else (len(v) - v.count(0),)

                def size(n, target):
                    return sum(kind(v) == target for v in product((-1, 0, 1), repeat=n))

                top = (w1, eps) if binary else (w1,)
                s = ((1,) * hw if binary else (1, -1) * (hw // 2)) + (0,) * (zeta - hw)
                space = [v for v in product((-1, 0, 1), repeat=zeta) if kind(v) == top]
                reps = sum(kind(t) == top and set(t) <= {-1, 0, 1}
                           for t in (tuple(a - b for a, b in zip(s, v)) for v in space))
                left = size((zeta + 1) // 2, tuple((x + 1) // 2 for x in top))
                right = size(zeta // 2, tuple(x // 2 for x in top))
                counts = meet_counts(zeta, hw, eps, binary)
                with self.subTest(binary=binary, zeta=zeta, hw=hw, eps=eps):
                    self.assertTrue(counts[4])
                    for value, expected in zip(counts[:4], (reps, len(space), left, right)):
                        self.assertAlmostEqual(exp(value), expected, delta=1e-9 * expected)


# Default to the installed sources when the backend tests are enabled.
PULLES_PATH = os.environ.get("PULLES_ESTIMATOR_PATH") or (
    str(backend_path("pulles")) if os.environ.get("RLWE_PARAMS_TEST_SAGE") else None)


@unittest.skipUnless(PULLES_PATH and importlib.util.find_spec("sage"),
                     "Requires Sage and PULLES_ESTIMATOR_PATH.")
class PullesTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from rlwe_params.adapters.pulles import PullesAdapter

        cls.adapter = PullesAdapter
        cls.backend = PullesAdapter(PULLES_PATH)

    def parameters(self, n=256, secret=None, error=None):
        return Parameters(n, 2**15, secret or SparseTernary(8, 8),
                          error or DiscreteGaussian("3.2"))

    def test_is_at_most_direct_primal_meet_calls(self):
        from sage.all import RealField, oo

        module = self.backend._malb._module
        LWE, ND, RC, Simulator = module.LWE, module.ND, module.RC, module.Simulator
        arguments = dict(n=256, q=2**15, Xs=ND.SparseTernary(16, None, 256),
                         Xe=ND.DiscreteGaussian("3.2"), m=oo)
        expected = (("primal-meet", LWE.Parameters(**arguments)),
                    ("rotated-primal-meet", LWE.RingParameters(**arguments)))
        self.assertEqual(self.backend.attacks, tuple(name for name, _ in expected))
        for name, native in expected:
            with self.subTest(attack=name):
                direct = LWE.primal_meet(native, red_cost_model=RC.MATZOV,
                                         red_shape_model=Simulator.GSA)
                bits = RealField(128, rnd="RNDD")(direct["rop"]).log2()
                attack = self.backend.attack(self.parameters(), name)
                self.assertLessEqual(attack.security_bits, Decimal(bits.str(truncate=False)))
        self.assertEqual(self.backend.configuration, {"shape_model": "GSA"})

    def test_model_matches_the_fork_at_a_few_points(self):
        from rlwe_params.adapters._exact import LN2, Meet, noisy

        parameters = Parameters(4096, 2**57, SparseTernary(32, 32), DiscreteGaussian("3.2"))
        checked = 0
        for ring in (False, True):
            model = Meet(4096, 57, 64, 3.2, False, 4096 if ring else 1)
            native = self.backend._native(parameters, ring)
            # Points near the minima, where the fork's floats are accurate.
            for zeta, beta in ((2400, 280), (2700, 300), (3200, 330)):
                model.bounds(zeta, inf)
                bits, point = model.evaluate(zeta, beta, inf)
                if noisy(point, model.k):
                    continue
                checked += 1
                with self.subTest(ring=ring, zeta=zeta, beta=beta):
                    fork = log2(self.backend._fork(native, zeta, beta, point["hw"]))
                    self.assertAlmostEqual(bits / LN2, fork, delta=1e-6)
        self.assertGreaterEqual(checked, 5)

    def test_support_size_matches_the_fork_below_1024_and_stays_finite_above(self):
        from sage.all import RR, binomial, ceil

        sparse = self.backend._malb._module.ND.SparseTernary
        for n, hw in ((256, 16), (4096, 1000), (8192, 1023)):
            for fraction in (1.0, 0.99):
                with self.subTest(n=n, hw=hw, fraction=fraction):
                    fork = ceil(binomial(n, hw) * RR(2.0**hw * fraction))
                    self.assertEqual(sparse(hw, None, n).support_size(fraction), fork)
        self.assertEqual(sparse(2048, None, 4096).support_size(),
                         ceil(binomial(4096, 2048) * RR(2)**2048))
        self.assertEqual(sparse(16, 8, 256).support_size(),
                         ceil(binomial(256, 8) * binomial(248, 8) * RR(1.0)))

    def test_secret_signs_do_not_matter_and_rotations_lower_the_cost(self):
        plain = self.backend.attack(self.parameters(), "primal-meet")
        rotated = self.backend.attack(self.parameters(), "rotated-primal-meet")
        self.assertLess(rotated.security_bits, plain.security_bits)
        unbalanced = self.backend.attack(self.parameters(secret=SparseTernary(11, 5)), "primal-meet")
        self.assertEqual(unbalanced.security_bits, plain.security_bits)

    def test_applicability_selection_and_failure(self):
        self.assertTrue(self.backend.supports(self.parameters()))
        self.assertTrue(self.backend.supports(self.parameters(n=4096, secret=SparseTernary(1024, 1024))))
        for parameters in (self.parameters(n=255), self.parameters(secret=Ternary()),
                           self.parameters(secret=SparseTernary(0, 0)),
                           self.parameters(error=DiscreteGaussian("0.01"))):
            with self.subTest(parameters=parameters):
                self.assertFalse(self.backend.supports(parameters))
                with self.assertRaises(UnsupportedParameters):
                    self.backend.attack(parameters, "primal-meet")
        # Outside the exact model, with a finite number of samples, the fork searches itself.
        backend = self.adapter(PULLES_PATH, attacks=("rotated-primal-meet",))
        module = backend._malb._module
        samples = Parameters(256, 2**15, SparseTernary(8, 8), DiscreteGaussian("3.2"), 512)
        with patch.object(module.LWE, "primal_meet", return_value={"rop": 2**127}) as attack:
            self.assertEqual(backend.attacks, ("rotated-primal-meet",))
            backend.attack(samples, "rotated-primal-meet")
            native = attack.call_args.args[0]
            self.assertEqual((native.ringdeg, native.rank, native.m), (256, 1, 512))
            self.assertIsNone(native.Xs.ones)
            attack.side_effect = RuntimeError("failed")
            with self.assertRaisesRegex(EstimationError, "rotated-primal-meet failed"):
                backend.attack(samples, "rotated-primal-meet")
        with self.assertRaises(ValueError):
            self.adapter(PULLES_PATH, attacks=("primal-meet", "primal-meet"))


if __name__ == "__main__":
    unittest.main()
