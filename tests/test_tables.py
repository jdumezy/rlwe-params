from contextlib import redirect_stderr, redirect_stdout
from decimal import Decimal
import io
import json
from pathlib import Path
import tempfile
from threading import Event, Lock
import time
import unittest
from unittest.mock import patch

from rlwe_params import (
    AttackEstimate, DiscreteGaussian, EstimationError, SparseTernary, Ternary, Uniform,
    render_tables, run_table,
)
from rlwe_params.cli import main
from rlwe_params.profiles import profile
from rlwe_params.tables import _prior, secret


class Curve:
    """Security proportional to n / logq, lower for sparser secrets."""

    name = "curve"
    cost_model = "MATZOV"
    configuration = {}
    attacks = ("primal", "dual")

    def __init__(self, reference, revision="r1", log=None, fail=None):
        self.reference = reference
        self.revision = revision
        self.log = [] if log is None else log
        self.fail = fail

    def supports(self, parameters):
        return True

    def attack(self, parameters, name):
        logq = parameters.q.bit_length() - 1
        self.log.append((parameters.n, logq, name))
        if self.fail is not None and self.fail(parameters):
            raise EstimationError("attack failed")
        density = min(Decimal("3.5"), Decimal(parameters.secret.h) / 20) \
            if isinstance(parameters.secret, SparseTernary) else Decimal("3.5")
        return AttackEstimate(name, density * parameters.n / logq + (0 if name == "primal" else 5))


def expected(log_n, label, target):
    weight = label if type(label) is int else \
        int(label[len("binary-"):]) if label.startswith("binary-") else None
    density = Decimal("3.5") if weight is None else min(Decimal("3.5"), Decimal(weight) / 20)
    return int(density * (1 << log_n) / target)


class TableTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.output = Path(directory.name) / "tables"
        self.log, self.lock = [], Lock()

    def run_grid(self, revision="r1", fail=None, **options):
        events = []

        def progress(key, *event):
            with self.lock:
                events.append((key, *event))

        settings = {"log_ns": [12, 13, 14], "secrets": ["ternary", 32], "targets": [128, 192],
                    "output": self.output, "cache": False, "jobs": 3,
                    "estimators": lambda reference: [Curve(reference, revision, self.log, fail)],
                    "progress": progress, **options}
        records, failures = run_table(**settings)
        return records, failures, events

    def test_grid_results_tables_and_warm_starts(self):
        records, failures, events = self.run_grid()
        self.assertEqual(failures, {})
        self.assertEqual(len(records), 12)
        for record in records.values():
            self.assertEqual(record["status"], "boundary")
            self.assertEqual(record["logq"], expected(record["log_n"], record["secret"], record["target"]))
            self.assertEqual(record["binding"], "curve / primal")
            self.assertEqual(set(record["costs"]), {"curve / primal", "curve / dual"})
            self.assertEqual(record["revisions"], {"curve": "r1"})
        first = {}
        for key, *event in events:
            if len(event) == 3:
                first.setdefault(key, event[0])
        # Each larger ring dimension starts from the extrapolated smaller ones.
        self.assertEqual(first["13:ternary:128"], 2 * records["12:ternary:128"]["logq"])
        self.assertEqual(first["14:32:192"], round(records["13:32:192"]["logq"] ** 2 /
                                                   records["12:32:192"]["logq"]))
        self.assertLessEqual(records["14:ternary:128"]["evaluations"], 5)
        stored = json.loads((self.output / "results.json").read_text())
        self.assertEqual(stored["cells"], records)
        self.assertEqual(stored["settings"]["profile"]["cost_model"], "MATZOV")
        table = (self.output / "128bits_security.md").read_text()
        self.assertIn(f"| logn \\ secret | ternary |\n| -------- | --: |\n"
                      f"| 12 | {expected(12, 'ternary', 128)} |", table)
        self.assertIn(f"| logn \\ h | 32 |\n| -------- | --: |\n| 12 | {expected(12, 32, 128)} |", table)
        self.assertIn("`curve` revision `r1`", table)
        self.assertIn("sigma = 3.2", table)
        self.assertNotIn("err", table)
        self.assertTrue((self.output / "192bits_security.md").is_file())
        export = self.export(128)
        self.assertEqual({key: value for key, value in export.items() if key != "cells"}, {
            "format": 2, "target": 128, "error": {"kind": "gaussian", "sigma": "3.2"},
            "samples": None, "lower": 15,
            "profile": {"name": "matzov", "cost_model": "MATZOV", "shape_model": "GSA",
                        "backends": ["malb", "tabog", "pulles"]},
        })
        # Dense secrets first, then by ring dimension within each secret.
        self.assertEqual([(cell["secret"]["kind"], cell["log_n"]) for cell in export["cells"]],
                         [(kind, log_n) for kind in ("ternary", "sparse_ternary") for log_n in (12, 13, 14)])
        record = records["13:32:128"]
        self.assertEqual(export["cells"][4], {
            "log_n": 13, "secret": {"kind": "sparse_ternary", "h": 32},
            "status": "boundary", "max_log_q": expected(13, 32, 128), "upper": 512,
            "security_bits": record["security_bits"], "binding_attack": "curve / primal",
            "revisions": {"curve": "r1"},
        })
        self.assertEqual(export["cells"][0]["secret"], {"kind": "ternary", "min": -1, "max": 1})
        self.assertEqual(self.export(192)["target"], 192)
        # The tables are rendered from results.json alone.
        rendered = {path.name: path.read_text() for path in self.output.glob("*bits_security.*")}
        for path in self.output.glob("*bits_security.*"):
            path.unlink()
        render_tables(self.output)
        self.assertEqual({path.name: path.read_text() for path in self.output.glob("*bits_security.*")},
                         rendered)

    def export(self, target):
        return json.loads((self.output / f"{target}bits_security.json").read_text())

    def test_rerun_reuses_cells_until_revisions_or_settings_change(self):
        records, _, _ = self.run_grid()
        calls = len(self.log)
        self.assertEqual(self.run_grid()[0], records)
        self.assertEqual(len(self.log), calls)
        changed, _, _ = self.run_grid(revision="r2")
        self.assertGreater(len(self.log), calls)
        self.assertEqual({record["revisions"]["curve"] for record in changed.values()}, {"r2"})
        with self.assertRaisesRegex(ValueError, "other settings"):
            self.run_grid(sigma="3.19")
        with self.assertRaisesRegex(ValueError, "other settings"):
            self.run_grid(profile=profile("matzov").restrict(["malb"]))

    def test_added_backends_lower_cells_and_revised_ones_can_raise_them(self):
        class Steep(Curve):
            """Like Curve, cheaper on sparse secrets by a factor scale."""

            name = "steep"

            def __init__(self, reference, revision, log, scale):
                super().__init__(reference, revision, log)
                self.scale = scale

            def attack(self, parameters, name):
                cost = super().attack(parameters, name)
                scale = self.scale if isinstance(parameters.secret, SparseTernary) else 1
                return AttackEstimate(name, cost.security_bits * scale)

        records, _, _ = self.run_grid()
        extended, _, _ = self.run_grid(estimators=lambda reference: [
            Curve(reference, "r1", self.log), Steep(reference, "s1", [], Decimal("0.9"))])
        for key, record in extended.items():
            with self.subTest(cell=key):
                self.assertEqual(record["revisions"], {"curve": "r1", "steep": "s1"})
                if record["secret"] == "ternary":
                    self.assertEqual(record["logq"], records[key]["logq"])
                    self.assertNotIn("previous", record)
                else:
                    self.assertEqual(record["logq"], int(Decimal("0.9") * expected(
                        record["log_n"], 32, 1) / record["target"]))
                    self.assertEqual(record["binding"], "steep / primal")
                    self.assertEqual(set(record["costs"]), {f"{name} / {attack}" for name in
                                     ("curve", "steep") for attack in ("primal", "dual")})
                    self.assertEqual(record["previous"]["logq"], records[key]["logq"])
        # A revision that removes the cheaper attack raises the cells back.
        fixed, _, _ = self.run_grid(estimators=lambda reference: [
            Curve(reference, "r1", self.log), Steep(reference, "s2", [], 1)])
        self.assertEqual({key: record["logq"] for key, record in fixed.items()},
                         {key: record["logq"] for key, record in records.items()})
        self.assertEqual({key: record["previous"]["logq"] for key, record in fixed.items()
                          if record["secret"] != "ternary"},
                         {key: record["logq"] for key, record in extended.items()
                          if record["secret"] != "ternary"})

    def test_failures_are_reported_and_retried(self):
        fail = lambda parameters: parameters.n == 8192 and isinstance(parameters.secret, Ternary)
        records, failures, events = self.run_grid(fail=fail)
        self.assertEqual(set(failures), {"13:ternary:128", "13:ternary:192"})
        self.assertEqual((records["13:ternary:128"]["status"], records["13:ternary:128"]["logq"]),
                         ("error", None))
        self.assertIn("attack failed", records["13:ternary:128"]["error"])
        self.assertIn(("13:ternary:128", failures["13:ternary:128"]), events)
        self.assertEqual(records["14:ternary:128"]["status"], "boundary")
        table = (self.output / "128bits_security.md").read_text()
        self.assertIn(f"| 12 | {expected(12, 'ternary', 128)} |\n| 13 | err\\* |", table)
        self.assertIn("\\* An estimator failed on this cell", table)
        failed = self.export(128)["cells"][1]
        self.assertEqual((failed["log_n"], failed["status"], failed["max_log_q"], failed["security_bits"]),
                         (13, "error", None, None))
        self.assertIn("attack failed", failed["error"])
        self.assertNotIn("error", self.export(128)["cells"][0])
        retried, failures, _ = self.run_grid()
        self.assertEqual((len(retried), failures), (12, {}))

    def test_search_limits_and_secret_labels(self):
        records, _, _ = self.run_grid(log_ns=[12], secrets=[1], targets=[128], upper=200)
        self.assertEqual(records["12:1:128"]["status"], "lower_bound_unsafe")
        self.output = self.output.with_name("bounded")
        records, _, _ = self.run_grid(log_ns=[12], secrets=[1, "ternary"], targets=[128], upper=50)
        self.assertEqual((records["12:ternary:128"]["logq"], records["12:ternary:128"]["status"]),
                         (50, "upper_bound"))
        table = (self.output / "128bits_security.md").read_text()
        self.assertIn("| 12 | >=50 |", table)
        self.assertIn("| 12 | -- |", table)
        self.assertEqual([(cell["status"], cell["max_log_q"], cell["upper"]) for cell in self.export(128)["cells"]],
                         [("at_least_upper", 50, 50), ("below_lower", None, 50)])
        self.assertEqual(secret(64), SparseTernary(32, 32))
        self.assertEqual(SparseTernary.weight(7), SparseTernary(3, 4))
        for label in (0, "dense", 1.5):
            with self.assertRaises(ValueError):
                secret(label)
        with self.assertRaisesRegex(ValueError, "at least one"):
            run_table(log_ns=[12], secrets=[], targets=[128], output=self.output)

    def test_secret_kinds_and_tables_keep_stored_columns(self):
        self.assertEqual(secret("binary-64"), SparseTernary(64, 0))
        self.assertEqual(secret("binary"), Uniform(0, 1))
        self.assertEqual(secret("gaussian", "3.19"), DiscreteGaussian("3.19"))
        for label in ("binary-0", "binary-064", "binary-x", "uniform"):
            with self.assertRaises(ValueError):
                secret(label)
        self.run_grid(log_ns=[12], secrets=["ternary", 32], targets=[128])
        records, failures, _ = self.run_grid(log_ns=[12, 13], secrets=["gaussian", "binary-64", "binary"],
                                             targets=[128])
        self.assertEqual(failures, {})
        self.assertEqual(records["13:binary-64:128"]["logq"], expected(13, "binary-64", 128))
        self.assertEqual(records["12:gaussian:128"]["secret"], "gaussian")
        table = (self.output / "128bits_security.md").read_text()
        # The first run's columns stay, in three tables with a fixed column order.
        self.assertIn("| logn \\ secret | ternary | binary | gaussian |", table)
        self.assertIn(f"| 12 | {expected(12, 'ternary', 128)} | {expected(12, 'binary', 128)} |", table)
        self.assertIn(f"| 13 |  | {expected(13, 'binary', 128)} |", table)
        self.assertIn(f"| logn \\ h | 32 |\n| -------- | --: |\n| 12 | {expected(12, 32, 128)} |\n| 13 |  |",
                      table)
        self.assertLess(table.index("Ternary, binary"), table.index("Sparse ternary secrets"))
        self.assertLess(table.index("Sparse ternary secrets"), table.index("Sparse binary secrets"))
        self.assertIn(f"| logn \\ h | 64 |\n| -------- | --: |\n| 12 | {expected(12, 'binary-64', 128)} |", table)
        secrets = [cell["secret"] for cell in self.export(128)["cells"] if cell["log_n"] == 12]
        self.assertEqual(secrets, [
            {"kind": "ternary", "min": -1, "max": 1}, {"kind": "binary", "min": 0, "max": 1},
            {"kind": "gaussian", "sigma": "3.2"},
            {"kind": "sparse_ternary", "h": 32},
            {"kind": "sparse_binary", "h": 64},
        ])

    def test_interruption_abandons_running_cells_and_starts_no_more(self):
        started, cancelled = Event(), Event()
        calls = []

        class Blocking(Curve):
            def attack(self, parameters, name):
                calls.append(parameters.n)
                started.set()
                if not cancelled.wait(30):
                    raise AssertionError("The running attack was not cancelled.")
                raise EstimationError("cancelled")

            def cancel(self):
                cancelled.set()

        def interrupt(*arguments, **options):
            started.wait(30)
            raise KeyboardInterrupt

        begun = time.monotonic()
        with patch("rlwe_params.tables.wait", side_effect=interrupt), \
                self.assertRaises(KeyboardInterrupt):
            run_table(log_ns=[12, 13], secrets=["ternary"], targets=[128], output=self.output,
                      cache=False, jobs=1, estimators=lambda reference: [Blocking(reference)])
        self.assertTrue(cancelled.is_set())
        self.assertLess(time.monotonic() - begun, 10)
        self.assertEqual(calls, [4096])

    def test_prior_ranks_attacks_from_the_nearest_cell_with_the_same_secret(self):
        records = {
            "12:64:128": {"log_n": 12, "secret": 64, "target": 128, "costs": {"a": "130", "b": "129"}},
            "13:64:192": {"log_n": 13, "secret": 64, "target": 192, "costs": {"a": "193", "b": "199"}},
            "13:ternary:128": {"log_n": 13, "secret": "ternary", "target": 128, "costs": {"c": "128"}},
            "12:32:128": {"log_n": 12, "secret": 32, "target": 128, "costs": {}},
        }
        self.assertEqual(_prior(records, 13, 64, 128), ("a", "b"))
        self.assertEqual(_prior(records, 12, 64, 128), ("b", "a"))
        self.assertEqual(_prior(records, 14, 32, 128), ())

    def test_cli_builds_the_grid(self):
        arguments = ["table", "--log-n", "12", "13", "--h", "32", "64", "--ternary",
                     "--sparse-binary", "64", "--binary", "--gaussian",
                     "--target", "128", "192", "--output", str(self.output), "--no-cache",
                     "--jobs", "2", "--backend", "malb"]
        output = io.StringIO()
        with patch("rlwe_params.tables.run_table", return_value=({}, {})) as call, \
                redirect_stdout(output):
            main(arguments)
        options = call.call_args.kwargs
        self.assertEqual((options["log_ns"], options["secrets"], options["targets"]),
                         ([12, 13], [32, 64, "binary-64", "ternary", "binary", "gaussian"], [128, 192]))
        self.assertEqual((options["sigma"], options["jobs"], options["cache"]), ("3.2", 2, False))
        self.assertEqual(options["profile"].backends, ("malb",))
        self.output.mkdir(parents=True, exist_ok=True)
        (self.output / "results.json").write_text(json.dumps({"cells": {
            "13:binary-64:192": {"log_n": 13, "secret": "binary-64", "target": 192},
            "12:32:192": {"log_n": 12, "secret": 32, "target": 192}}}))
        with patch("rlwe_params.tables.run_table", return_value=({}, {})) as call, \
                redirect_stdout(io.StringIO()):
            main(["table", "--output", str(self.output), "--ternary"])
        options = call.call_args.kwargs
        self.assertEqual((sorted(options["log_ns"]), options["secrets"], options["targets"]),
                         ([12, 13], ["ternary"], [192]))
        with patch("rlwe_params.tables.run_table", return_value=({}, {"12:32:128": RuntimeError("x")})):
            with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()) as errors, \
                    self.assertRaises(SystemExit) as failure:
                main(arguments)
        self.assertEqual(failure.exception.code, 1)
        self.assertIn("[12:32:128] failed: x", errors.getvalue())


if __name__ == "__main__":
    unittest.main()
