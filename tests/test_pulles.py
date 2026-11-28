import importlib.util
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

    def test_matches_direct_primal_meet_calls(self):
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
                self.assertEqual(str(attack.security_bits), bits.str(truncate=False))
        self.assertEqual(self.backend.configuration, {"shape_model": "GSA"})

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
        backend = self.adapter(PULLES_PATH, attacks=("rotated-primal-meet",))
        module = backend._malb._module
        with patch.object(module.LWE, "primal_meet", return_value={"rop": 2**127}) as attack:
            self.assertEqual(backend.attacks, ("rotated-primal-meet",))
            backend.attack(self.parameters(), "rotated-primal-meet")
            native = attack.call_args.args[0]
            self.assertEqual((native.ringdeg, native.rank), (256, 1))
            self.assertIsNone(native.Xs.ones)
            attack.side_effect = RuntimeError("failed")
            with self.assertRaisesRegex(EstimationError, "rotated-primal-meet failed"):
                backend.attack(self.parameters(), "rotated-primal-meet")
        with self.assertRaises(ValueError):
            self.adapter(PULLES_PATH, attacks=("primal-meet", "primal-meet"))


if __name__ == "__main__":
    unittest.main()
