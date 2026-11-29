"""Backend program for TabOg's rotated primal-hybrid attacks. Runs in Sage."""

import builtins
from hashlib import sha256
import importlib
from math import log2
from pathlib import Path
import sys
from types import ModuleType

from ..backend import EstimationError, UnsupportedParameters
from ..installation import backend_path
from ..parameters import Parameters, SparseTernary
from ..protocol import serve
from ..results import AttackEstimate
from .malb import MalbAdapter
from ._source import source_revision


ATTACKS = {
    "primal-projected-cvp": {"babai": False, "mitm": False},
    "primal-without-mitm": {"babai": True, "mitm": False},
    "primal-mitm-square-root": {"babai": True, "mitm": True, "mitm_heuristic": "square root"},
    "primal-mitm-estimator": {"babai": True, "mitm": True, "mitm_heuristic": "estimator"},
}


def _load_rotated(source, dependency, revision):
    name = "_rlwe_tabog_" + sha256(revision.encode()).hexdigest()
    if name in sys.modules:
        return sys.modules[name]
    package = ModuleType("lattice_estimator")
    package.estimator = dependency

    def backend_import(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and name == "lattice_estimator":
            return package
        prefix = "lattice_estimator.estimator"
        if level == 0 and (name == prefix or name.startswith(prefix + ".")):
            imported = importlib.import_module(dependency.__name__ + name[len(prefix):])
            return imported if fromlist else package
        return builtins.__import__(name, globals, locals, fromlist, level)

    spec = importlib.util.spec_from_file_location(name, source)
    module = importlib.util.module_from_spec(spec)
    # Bind upstream's absolute imports to this checkout's dependency only.
    module.__dict__["__builtins__"] = {**vars(builtins), "__import__": backend_import}
    sys.modules[name] = module
    try:
        spec.loader.exec_module(module)
    except Exception:
        del sys.modules[name]
        raise
    return module


class TabOgAdapter:
    """Use PrimalHybrid and its lattice_estimator submodule from a TabOg checkout."""

    name = "TabOg/mlwe-hybrids"

    def __init__(self, path=None, *, attacks=None, cost_model="MATZOV", shape_model="GSA"):
        selected = tuple(ATTACKS) if attacks is None else tuple(attacks)
        if not selected or len(set(selected)) != len(selected) or set(selected) - ATTACKS.keys():
            raise ValueError(f"Select distinct attacks from {tuple(ATTACKS)}.")
        primal = (backend_path("tabog") if path is None else Path(path).resolve()) / "PrimalHybrid"
        source = primal / "lwe_rot_primal.py"
        if not source.is_file():
            raise ValueError("Run 'rlwe-params setup tabog', "
                             "or pass a mlwe-hybrids checkout path.")
        self._malb = MalbAdapter(primal / "lattice_estimator", cost_model=cost_model,
                                  shape_model=shape_model)
        revision = source_revision({"tabog": source, "adapter": Path(__file__),
                                    "exact": Path(__file__).with_name("_exact.py")}, {})
        self.revision = f"tabog={revision}|malb={self._malb.revision}"
        import numpy

        self.runtime = {**self._malb.runtime, "numpy": numpy.__version__}
        self._rotated = _load_rotated(source, self._malb._module, self.revision)
        self.cost_model = cost_model
        self.attacks = tuple(name for name in ATTACKS if name in selected)

    @property
    def configuration(self):
        return self._malb.configuration

    def _cost(self, parameters, name):
        """TabOg's cost at the exact minimum of its model, or its own search outside the model.

        The lattice rank d follows TabOg's formula, as in its search (optimize_d=False).
        """
        from ._exact import Tab, covers, minimum, noisy, rounded

        options = ATTACKS[name]
        models = dict(red_cost_model=self._malb._reduction, red_shape_model=self._malb._shape)
        native = self._malb._parameters(parameters)
        scope = covers(parameters, self.cost_model, self._malb._shape_name)
        if scope is None:
            return self._malb._bits(self._rotated.rot_primal_hybrid(
                native, poly_degree=parameters.n, **models, **options)["rop"])
        n = parameters.n
        model = Tab(n, log2(parameters.q), parameters.secret, scope[0], options["babai"],
                    options["mitm"], options.get("mitm_heuristic"))
        bits, point = minimum(model)
        if point is None or noisy(point, n):
            return rounded(bits)
        p = native.normalize()
        zeta, beta, m = point["zeta"], point["beta"], p.m + p.n
        if zeta == 0:
            cost = self._rotated.PrimalHybrid.cost(
                beta, p, zeta=0, babai=options["babai"], mitm=options["mitm"], m=m,
                search_space=1, hit_probability=1.0, **models)
        else:
            space, hit = self._rotated.rot_guessing_set_and_hit_probability(
                zeta, p.Xs, point["hw"], n)
            cost = self._rotated.RotPrimalHybrid.cost(
                beta, p, zeta=zeta, m=m, search_space=space, hit_probability=hit, poly_degree=n,
                **models, **options)
        if not abs(log2(cost["rop"]) - bits) <= 1e-6:
            raise EstimationError(f"TabOg gives {log2(cost['rop'])} bits at {point}, "
                                  f"the model {bits}.")
        return self._malb._bits(cost["rop"])

    def supports(self, parameters: Parameters) -> bool:
        if not self._malb.supports(parameters):
            return False
        if parameters.n < 2 or parameters.n & (parameters.n - 1):
            return False
        if not isinstance(parameters.secret, SparseTernary) or parameters.secret.h == 0:
            return False
        native = self._malb._parameters(parameters).normalize()
        return isinstance(native.Xs, self._malb._module.ND.SparseTernary)

    def attack(self, parameters: Parameters, name: str) -> AttackEstimate:
        if not self.supports(parameters):
            raise UnsupportedParameters(
                "TabOg requires a power-of-two ring and a nonzero sparse ternary secret "
                "that remains sparse ternary after LWE normalization."
            )
        if name not in self.attacks:
            raise ValueError(f"Attack {name!r} is not selected.")
        try:
            return AttackEstimate(name, self._cost(parameters, name))
        except Exception as exc:
            raise EstimationError(f"TabOg attack {name} failed: {exc}") from exc


if __name__ == "__main__":
    serve(TabOgAdapter)
