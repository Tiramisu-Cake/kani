# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Exercise byte-level rank binding, preflight custody and sequential phase gates."""

import json
import os
from pathlib import Path
import sys
import tempfile
import time
import unittest
from unittest.mock import patch

import composite_evidence as evidence
import composite_request as spec
import composite_run as job
import goto_binary as gb
import rank_split_run as rank
import run
from test_cost_split import metadata, native_output
from test_goto_binary import leaf, location


def expr(id, *operands, **named):
    return (id, list(operands), named)


U64 = expr("unsignedbv", width=leaf("64"))
PTR = expr("pointer", U64, width=leaf("64"))
FAT = expr("struct_tag", identifier=leaf("tag-slice"))
CONST_FAT = expr("struct_tag", identifier=leaf("tag-const-slice"))
TUPLE = expr("struct_tag", identifier=leaf("tag-modifies"))
OUTER = expr("struct_tag", identifier=leaf("tag-rustcall"))
CAPTURE = expr("struct_tag", identifier=leaf("tag-capture"))
PTR_REF = expr("pointer", PTR, width=leaf("64"))


def layout(name, *fields):
    return {"name": name, "type": expr("struct", components=expr("", *(
        expr("", name=leaf(field), type=typ) for field, typ in fields)))}


def function_type(*names):
    return expr("code", parameters=expr("", *(expr("parameter", **{"#identifier": leaf(name)}) for name in names)))


def symbol(name, typ=PTR):
    return expr("symbol", identifier=leaf(name), type=typ)


def assign(lhs, rhs):
    return {"kind": 13, "code": expr("code", lhs, rhs, statement=leaf("assign"))}


def member(owner, field, typ):
    return expr("member", owner, component_name=leaf(field), type=typ)


def call(callee, *args, lhs=None, loc=None):
    return {"kind": 16, "code": expr("code", lhs or leaf("nil"), symbol(callee),
                                     expr("arguments", *args), statement=leaf("function_call")),
            "location": loc or location(50)}


def integer(value):
    return expr("constant", value=leaf(f"{value:X}"), type=U64)


def sample(*, check=False, offset=10, length=11, same_base=True, flows=True, alternate=False, check_assigns=True,
           offset_model=None, offset_operand=None, check_shape="cast", literal_base=True):
    writer = gb.Writer()
    base, tail = symbol("b"), symbol("tail")
    pointer = base if same_base else symbol("foreign")
    allocation = symbol("slice", FAT)
    tmp = symbol("tmp", FAT)
    wrapper = expr("code", **({"#spec_assigns": expr("", symbol("__CPROVER_object_upto"))}
                              if check_assigns else {}))
    writer.symbols([{"name": "insert", "pretty_name": spec.INSERT_TAIL,
                     "type": function_type("param_b", "param_tail", "param_cmp")},
                    {"name": "register", "type": function_type("register_arg")},
                    {"name": "closure", "type": function_type("capture_arg")},
                    {"name": "raw", "pretty_name": evidence.RAW_SLICE},
                    {"name": "metadata", "pretty_name": evidence.SLICE_METADATA},
                    {"name": "const_parts", "pretty_name": evidence.CONST_SLICE_PARTS},
                    {"name": "force_closure",
                     "pretty_name": spec.INSERT_TAIL.split("::<")[0] + "::kani_force_fn_once::<(), example>",
                     "type": function_type("closure_in")},
                    {"name": "write", "pretty_name": "kani::internal::write_any_slice::<u64>"},
                    {"name": "wrapper", "type": wrapper},
                    {"name": "offset", "pretty_name": offset_model or "unused"},
                    layout("tag-slice", ("data", PTR), ("len", U64)),
                    layout("tag-const-slice", ("data", PTR), ("len", U64)),
                    layout("tag-modifies", ("0", CONST_FAT)), layout("tag-rustcall", ("0", TUPLE)),
                    layout("tag-capture", ("0", PTR_REF))])
    plus = expr("plus", pointer, integer(offset), type=PTR)
    if offset_model:
        root = [call("offset", pointer, offset_operand or integer(offset), lhs=tail)]
    else:
        root = [assign(tail, plus)]
    if alternate:
        root = [{"kind": gb.GOTO, "condition": symbol("condition"), "targets": [3]}, assign(tail, plus),
                {"kind": gb.GOTO, "targets": [4]}, assign(tail, pointer) | {"target_number": 3},
                {"kind": 5, "target_number": 4}]
    root += [call("insert", base, tail, symbol("cmp"))]
    other = symbol("other_slice", FAT)
    source = allocation if flows else other
    captured_base = member(symbol("capture_arg", CAPTURE), "0", PTR_REF)
    raw_base = expr("dereference", captured_base, type=PTR) if literal_base else symbol("foreign_begin")
    literal = call("raw", raw_base, integer(length), lhs=allocation, loc=location(spec.MODIFIES_LINES[0], "closure"))
    cap, stabilized = symbol("capture", CAPTURE), symbol("stabilized", CAPTURE)
    insert = [assign(cap, expr("struct", expr("address_of", symbol("param_b"), type=PTR_REF), type=CAPTURE)),
              call("force_closure", cap, lhs=stabilized),
              call("register" if check else "closure", stabilized)]
    if check:
        data = member(source, "data", PTR)
        length_member = member(source, "len", U64)
        target = symbol("const_slice", CONST_FAT)
        closure = [literal]
        if check_shape in ("helpers", "foreign_helper"):
            metadata = symbol("metadata_value", U64)
            constructor = "const_parts" if check_shape == "helpers" else "other_parts"
            closure += [call("metadata", source, lhs=metadata), call(constructor, data, metadata, lhs=target)]
        elif check_shape == "coercion":
            closure.append(assign(target, expr("typecast", source, type=CONST_FAT)))
        else:
            if check_shape == "foreign_metadata":
                closure.append(call("raw", symbol("other_base"), integer(length), lhs=other))
                length_member = member(other, "len", U64)
            if check_shape == "new_length":
                length_member = integer(length)
            closure.append(assign(target, expr("struct", data, length_member, type=CONST_FAT)))
        if check_shape == "overwrite":
            closure.append(assign(member(target, "len", U64), integer(0)))
        tuple_value = symbol("wrapper_arg", TUPLE)
        rustcall_args = symbol("rustcall_args", OUTER)
        closure += [assign(tuple_value, expr("struct", target, type=TUPLE)),
                    assign(rustcall_args, expr("struct", tuple_value, type=OUTER)),
                    call("wrapper", symbol("wrapper_capture"), member(rustcall_args, "0", TUPLE))]
    else:
        addr = symbol("address")
        closure = [literal, assign(addr, expr("address_of", source)), assign(tmp, expr("dereference", addr)),
                   call("write", tmp)]
    writer.functions([("harness", root), ("insert", insert), ("closure", closure),
                      ("register", [call("closure", symbol("register_arg", CAPTURE))]),
                      ("force_closure", [{"kind": 12, "code": expr("code", symbol("closure_in", CAPTURE))}]),
                      ("write", []), ("raw", [{"kind": 9}]), ("wrapper", []), ("offset", [{"kind": 9}]),
                      ("metadata", [{"kind": 9}]), ("const_parts", [{"kind": 9}]), ("other_parts", [{"kind": 9}])])
    return bytes(writer.out)


class CompositeTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix="composite-test-")
        self.addCleanup(directory.cleanup)
        self.state = Path(directory.name)
        self.request = spec.load()

    def test_bind_constant_from_binary_and_join_havoc(self):
        row = spec.profile(13, "replace", 10)
        path = self.state / "model.out"
        path.write_bytes(sample())
        data = evidence.bind(path, "harness", row, "-", time.monotonic() + 5)
        self.assertEqual((data["tail_offset"], data["modifies_words"], data["modifies_bytes"]), (10, 11, 88))
        self.assertEqual(data["literal_slice_consumer"]["callee"], "write")
        self.assertIs(data["literal_slice_base_matches_insert_tail"], True)
        for fault, message in [({"offset": 9}, "required literal"), ({"length": 10}, "rank plus one"),
                               ({"same_base": False}, "required literal"), ({"flows": False}, "havoc"),
                               ({"alternate": True}, "ambiguous"), ({"literal_base": False}, "different base")]:
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, message):
                path.write_bytes(sample(**fault))
                evidence.bind(path, "harness", row, "-", time.monotonic() + 5)

    def test_check_requires_same_literal_in_the_real_wrapper(self):
        row = spec.profile(13, "check", 10)
        path = self.state / "model.out"
        for shape in ("cast", "coercion", "helpers"):
            with self.subTest(shape=shape):
                path.write_bytes(sample(check=True, check_shape=shape))
                data = evidence.bind(path, "harness", row, "wrapper", time.monotonic() + 5)
                self.assertEqual(data["check_assigns_targets"], 1)
        for fault, message in [({"check_assigns": False}, "object-upto"), ({"flows": False}, "modifies tuple"),
                               ({"check_shape": "foreign_metadata"}, "modifies tuple"),
                               ({"check_shape": "foreign_helper"}, "modifies tuple"),
                               ({"check_shape": "new_length"}, "modifies tuple"),
                               ({"check_shape": "overwrite"}, "modifies tuple"),
                               ({"literal_base": False}, "different base"),
                               ({"length": 10}, "rank plus one")]:
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, message):
                path.write_bytes(sample(check=True, **fault))
                evidence.bind(path, "harness", row, "wrapper", time.monotonic() + 5)

    def test_failed_bind_keeps_bounded_binary_diagnostic_in_the_root_receipt(self):
        row = spec.profile(13, "check", 10)
        before = self.state / "before.out"
        before.write_bytes(sample(check=True, check_shape="foreign_metadata"))
        path = self.state / "root.json"
        record = rank.new_root(row)
        values = {"<goto-cc>": "unused", "<linked>": "unused", "<before>": str(before), "<harness>": "harness"}
        real_phase = job.base.phase

        def phase(rec, journal, name, *args, **kwargs):
            if name != "specialize":
                return real_phase(rec, journal, name, *args, **kwargs)

        memory = {"physical_kib": 16 * 1024**2, "available_kib": 8 * 1024**2,
                  "pressure": "CLEAR", "pressure_avg10": 0.0}
        with (patch.object(job.base, "phase", side_effect=phase),
              patch.object(job.base.supervisor, "memory_snapshot", return_value=memory),
              self.assertRaisesRegex(job.base.PhaseStopped, "bind: EXITED, exit 1")):
            job.bind(record, path, row, self.request, self.state, os.environ.copy(),
                     time.monotonic() + 60, values, "harness", "wrapper")
        self.assertIn("modifies tuple", record["phases"]["bind"]["stderr_tail"])
        diagnostic = record["binding_diagnostic"]
        self.assertEqual(diagnostic["status"], "REJECTED")
        self.assertEqual(diagnostic["input"]["sha256"], record["files"]["before"]["sha256"])
        self.assertNotIn("binding", record)
        self.assertLessEqual(record["files"]["bind_diagnostic"]["bytes"], spec.BIND_DIAGNOSTIC_BYTES)
        self.assertIn("wrapper", {item.get("callee") for item in diagnostic["argument_chain"]})
        self.assertIn("ASSIGN", {item["kind"] for item in diagnostic["argument_chain"]})

    def test_bind_diagnostic_caps_trace_size_and_marks_truncation(self):
        model = gb.parse(sample(check=True))
        body = dict(model.functions)["closure"]
        repeated = {"closure": body * 50}
        trace = evidence.BindTrace()
        trace.input = evidence.input_identity(model)
        for i in range(len(repeated["closure"])):
            trace.instruction(model, repeated, "closure", i)
        diagnostic = trace.rejected(ValueError("not admitted"))
        self.assertTrue(diagnostic["truncated"])
        self.assertLessEqual(len(diagnostic["argument_chain"]), 32)
        self.assertLessEqual(len(json.dumps(diagnostic, ensure_ascii=False, indent=2).encode()) + 1,
                             spec.BIND_DIAGNOSTIC_BYTES)

    def test_binds_offset_model_function_call_to_the_insertion_tail(self):
        row = spec.profile(13, "replace", 10)
        path = self.state / "model.out"
        path.write_bytes(sample(offset_model=spec.OFFSET_MODEL))
        data = evidence.bind(path, "harness", row, "-", time.monotonic() + 5)
        self.assertEqual(data["tail_binding"]["form"], "offset_model_call")
        self.assertEqual(data["tail_binding"]["call"]["pretty"], spec.OFFSET_MODEL)
        self.assertEqual(data["tail_binding"]["call"]["arguments"][1]["value"], "A")
        for fault, message in (
            ({"offset": 9}, "required literal"),
            ({"same_base": False}, "required literal"),
            ({"offset_operand": symbol("symbolic_rank", U64)}, "required literal"),
            ({"offset_operand": symbol("wrong_type")}, "unexpected pointer or offset type"),
            ({"offset_model": spec.OFFSET_MODEL + "_lookalike"}, "required literal"),
        ):
            with self.subTest(fault=fault), self.assertRaisesRegex(ValueError, message):
                path.write_bytes(sample(**({"offset_model": spec.OFFSET_MODEL} | fault)))
                evidence.bind(path, "harness", row, "-", time.monotonic() + 5)

    def test_prepare_reserves_a_full_setup_window_before_preflighting_every_root(self):
        for stage, rows in self.request["stages"].items():
            with self.subTest(stage=stage):
                state = self.state / stage
                state.mkdir()
                start = time.monotonic()
                deadline = start + spec.LIMITS["prepare_seconds"] - 60
                result = {"outcome": "COMPLETE", "cleanup_safe": True}
                with (patch.object(job.patch, "prepare") as setup,
                      patch.object(job.base, "checkout"),
                      patch.object(job, "preflight", return_value=result) as preflight):
                    job.prepare(state, state / "std", state / "tool", self.request, deadline, stage=stage)
                setup_deadline = setup.call_args.args[-1]
                self.assertGreaterEqual(setup_deadline - start, spec.KANI_SETUP_SECONDS)
                self.assertGreater(deadline - setup_deadline, len(rows) * spec.PREFLIGHT_SLOT)
                self.assertEqual([item.args[-2]["id"] for item in preflight.call_args_list],
                                 [row["id"] for row in rows])

    def test_boundaries_reserve_check_and_replace_windows_inside_the_job(self):
        rows = spec.roster(self.request)
        ranked = [row for row in rows if row["rank"] is not None]
        self.assertEqual(len(ranked), 108)
        self.assertEqual({(row["kind"], row["window_seconds"], row["phase_seconds"]["cbmc"],
                           row["phase_seconds"]["dfcc_loop"]) for row in ranked},
                         {("check", 310, 140, 45), ("replace", 210, 58, 45)})
        self.assertEqual({(row["window_seconds"], row["phase_seconds"]["cbmc"])
                          for row in rows if row["rank"] is None}, {(155, 45)})
        totals = [sum(row["window_seconds"] for row in self.request["stages"][stage]) for stage in spec.ORDER]
        self.assertEqual(totals, [6705, 7225, 7745, 8265])
        reserved = max(totals) + 2 * spec.ATTESTATION_RESERVE + spec.STEP_HEADROOM
        self.assertEqual(spec.LIMITS["measure_seconds"] - reserved, 75)
        self.assertEqual(spec.LIMITS["job_seconds"], 355 * 60)
        self.assertEqual(list(spec.boundaries().values()), [60*i for i in (60, 85, 90, 194, 199, 341, 347)])
        with patch.dict(spec.LIMITS, {"measure_seconds": reserved}):
            with self.assertRaisesRegex(ValueError, "n16 roots exceed the measure window [(]8445 s"):
                spec.boundaries()
        with patch.dict(spec.LIMITS, {"prepare_seconds": 60 + spec.KANI_SETUP_SECONDS + 33 * spec.PREFLIGHT_SLOT}):
            with self.assertRaisesRegex(ValueError, "n16 has no Kani build and preflight reserve"):
                spec.boundaries()
        with patch.dict(spec.CBMC_FORECAST, {"check": 66}):
            with self.assertRaisesRegex(ValueError, "twice the phase forecasts"):
                spec.boundaries()

    def test_finish_reports_per_length_metrics_for_started_processes(self):
        cases = [
            ("check", 1, "COMPLETED", "EXITED", 5.2),
            ("replace", 1, "COMPLETED", "TIMEOUT", 25.3),
            ("check", 2, "INCOMPLETE", "TIMEOUT", 34.1),
            ("replace", 2, "NOT_STARTED", "DEADLINE_BEFORE_START", 0.01),
        ]
        for kind, r, status, stop_reason, seconds in cases:
            row = spec.profile(13, kind, r)
            record = rank.new_root(row) | {"outcome": "ERROR"}
            record["phases"]["dfcc_loop"] = {"status": status, "stop_reason": stop_reason, "wall_seconds": seconds}
            record["phases"]["cbmc"] = {"status": status, "wall_seconds": seconds + 2, "peak_rss_kib": 110 + r}
            if (kind, r) == ("check", 1):
                record.update(outcome="COMPLETE", wall_seconds=12)
                record["cbmc"]["verdict"] = "SUCCESS"
            run.dump(self.state / (row["id"] + ".json"), record)
        with patch.object(job.patch, "publish") as publish:
            job.finish(self.state, {}, time.monotonic() + 30, stage="n13")
        records = publish.call_args.args[-1]
        report = records["SUMMARY.json"]
        self.assertEqual(list(report["roots"]), ["n13"])
        summaries = {row["id"]: row for row in report["roots"]["n13"]}
        for kind, r, status, _, seconds in cases:
            root = f"n13-r{r}-{kind}"
            self.assertEqual(summaries[root]["dfcc_wall_seconds"], None if status == "NOT_STARTED" else seconds)
            self.assertEqual(records[root + ".json"]["phases"]["dfcc_loop"]["wall_seconds"], seconds)
        self.assertIsNone(summaries["n13-base"]["dfcc_wall_seconds"])
        self.assertNotIn("n16-r15-check.json", records)
        self.assertEqual(list(report["by_length"]), ["n13"])
        metrics = report["by_length"]["n13"].copy()
        self.assertAlmostEqual(metrics.pop("cbmc_total_wall_seconds"), 70.6)
        self.assertEqual(metrics, {
            "planned_roots": 27, "successful_roots": 1, "success_fraction": 1 / 27,
            "cbmc_timed_roots": 3, "cbmc_wall_seconds_max": 36.1,
            "dfcc_wall_seconds_max": 34.1, "root_wall_seconds_max": 12,
            "cbmc_peak_rss_kib_max": 112, "root_peak_rss_kib_max": 112,
        })

    def test_inspects_memory_write_frame_in_the_wrapped_check_call_tree(self):
        path = self.state / "after.out"
        wrapped = "wrapper_wrapped_for_contract_checking"
        loc = location(47, "memcpy", "<builtin-library-memcpy>")
        loc[2].update(property_class=leaf("assigns"),
                      comment=leaf("Check that array_replace(dst, ...) is allowed by the assigns clause"))
        for frame_edge in (True, False):
            writer = gb.Writer()
            writer.symbols([])
            writer.functions([("harness", [call("wrapper"), call("memcpy")]), ("wrapper", [call(wrapped)]),
                              (wrapped, [call("memcpy")] if frame_edge else []),
                              ("memcpy", [{"kind": gb.ASSERT, "location": loc}])])
            path.write_bytes(writer.out)
            if not frame_edge:
                with self.assertRaisesRegex(ValueError, "no bound assigns"):
                    evidence.inspect_frame(path, "harness", "wrapper", time.monotonic() + 5)
            else:
                data = evidence.inspect_frame(path, "harness", "wrapper", time.monotonic() + 5)
                self.assertEqual([x["function"] for x in data["sites"][0]["call_path"]], [wrapped, "memcpy"])

    def test_native_assigns_reconciled_to_the_inspected_site(self):
        row = spec.profile(13, "check", 10)
        native = native_output(row)
        assertion = {"file": "/std/smallsort.rs", "line": "760", "comment": "Check that *dst is assignable"}
        frame = {"sites": [{"location": assertion}]}
        prop = {"property": "wrapped.assigns.3", "status": "SUCCESS", "sourceLocation": assertion,
                "description": assertion["comment"]}
        native[1]["result"].append(prop)
        self.assertEqual(evidence.check_inventory(native, 10, row, frame)["bound_frame_successes"], 1)
        prop["sourceLocation"] = assertion | {"line": "761"}
        self.assertEqual(evidence.check_inventory(native, 10, row, frame)["bound_frame_successes"], 0)

    def test_exact_check_metadata(self):
        row = spec.profile(13, "check", 4)
        observed = metadata(row)
        attrs = observed["attributes"]
        attrs["kind"] = {"ProofForContract": {"target_fn": row["check"]}}
        observed["contract"] = {"contracted_function_name": "a_wrapper", "recursion_tracker": None}
        self.assertEqual(job.validate_metadata(observed, row), observed["mangled_name"])
        for contract in (None, {}, {"contracted_function_name": "x", "recursion_tracker": "r"}):
            with self.subTest(contract=contract), self.assertRaisesRegex(ValueError, "nonrecursive"):
                job.validate_metadata(observed | {"contract": contract}, row)

    def test_retains_codegen_input_and_rejects_partial_foreign_or_changed_models(self):
        row = spec.profile(13, "guard")
        (self.state / "models").mkdir()

        def codegen(_receipt, _path, phase, argv, work, _env, _deadline, **_kwargs):
            self.assertEqual(phase, "codegen")
            self.assertIn("--only-codegen", argv)
            symtab = work / "core.symtab.out"
            symtab.write_bytes(b"symbol table")
            (work / "core.out").write_bytes(b"linked model")
            run.dump(work / "core.kani-metadata.json", {"proof_harnesses": [metadata(row) | {"goto_file": str(symtab)}]})
            _receipt["phases"]["codegen"] = {"accepted_exit": True, "exit_code": 0}

        end = time.monotonic() + 60
        with (patch.object(job.shared, "identity", return_value={"clean": True}),
              patch.object(job.base, "phase", side_effect=codegen)):
            record = job.preflight(self.state, self.state / "std", self.state / "tool", row, end)
        self.assertEqual(record["outcome"], "COMPLETE")
        saved, _, model = job.load_model(self.state, row, end)
        self.assertEqual(model.read_bytes(), b"linked model")
        path = job.receipt_path(self.state, row)
        for bad in (None, saved | {"outcome": "RUNNING"}, saved | {"cfg": []}, saved | {"outcome": "NOT_RUN"},
                    saved | {"phases": {"codegen": {"accepted_exit": True, "exit_code": True}}}):
            with self.subTest(bad=bad is None), self.assertRaises(ValueError):
                run.dump(path, bad)
                job.load_model(self.state, row, end)
        run.dump(path, saved)
        model.write_bytes(b"changed bytes")
        with self.assertRaisesRegex(ValueError, "phase input changed"):
            job.load_model(self.state, row, end)

    def test_schedule_preserves_order_and_failure_gates(self):
        for n, (stage, rows) in zip((13, 14, 15, 16), self.request["stages"].items()):
            with self.subTest(stage=stage):
                ordered = [f"n{n}-{kind}" for kind in ("base", "guard", "exit")]
                ordered += [f"n{n}-r{r}-{kind}" for r in range(1, n) for kind in ("check", "replace")]
                self.assertEqual([row["id"] for row in rows], ordered)
                self.assertEqual(set(rows[1]["covers"]), {"Composite boundary returns"}
                                 | {f"Composite guard k={k}" for k in range(1, n)})
                self.assertNotIn("composite_boundary_exited", [a["name"] for a in rows[1]["anchors"]])
        rows = self.request["stages"]["n16"]
        ordered = [row["id"] for row in rows]
        for failing, unsafe, skipped, reason in [
            (None, False, None, None),
            ("n16-r15-check", False, "n16-r15-replace", "LITERAL_CHECK_DID_NOT_SUCCEED"),
            ("n16-r15-replace", False, None, None),
            ("n16-r4-check", False, "n16-r4-replace", "LITERAL_CHECK_DID_NOT_SUCCEED"),
            ("n16-base", True, "n16-guard", "PREVIOUS_CLEANUP_UNCONFIRMED"),
        ]:
            with self.subTest(failing=failing):
                calls = []

                def execute(row):
                    calls.append(row["id"])
                    result = rank.new_root(row)
                    failed = row["id"] == failing
                    result.update(outcome="ERROR" if failed else "COMPLETE", cleanup_safe=not (failed and unsafe))
                    result["cbmc"]["verdict"] = "UNKNOWN" if failed else "SUCCESS"
                    run.dump(self.state / (row["id"] + ".json"), result)
                    return result

                self.assertEqual(job.schedule(self.state, rows, execute), failing is None)
                expected = ordered[:1] if unsafe else [root for root in ordered if root != skipped]
                self.assertEqual(calls, expected)
                if skipped:
                    item = job.base.read_object(self.state / (skipped + ".json"))
                    self.assertEqual((item["cbmc"]["verdict"], item["reason"]), ("NOT_RUN", reason))
                if "n16-r15-replace" in calls:
                    item = job.base.read_object(self.state / "n16-r15-replace.json")
                    self.assertEqual(item["paired_check"], job.goto.file_identity(self.state / "n16-r15-check.json"))

    def test_short_phases_launch_under_the_production_supervisor_grace(self):
        args = [sys.executable, "-c", "print('phase ran')"]
        state = self.state / "phase.json"
        times = spec.profile(13, "check", 1)["phase_seconds"]
        short_phases = ("specialize", "bind", "inspect", "add_library",
                        "undefined_functions", "rewrite_backedges", "project")
        memory = {"physical_kib": 16 * 1024**2, "available_kib": 8 * 1024**2,
                  "pressure": "CLEAR", "pressure_avg10": 0.0}
        with patch.object(job.base.supervisor, "memory_snapshot", return_value=memory):
            old = job.patch.new_record(("specialize",))
            with self.assertRaisesRegex(job.base.PhaseStopped, "DEADLINE_BEFORE_START"):
                job.base.phase(old, state, "specialize", args, self.state / "old", os.environ.copy(),
                               time.monotonic() + 30, seconds=7, cwd=self.state)
            current = job.patch.new_record(short_phases)
            for name in short_phases:
                with self.subTest(phase=name):
                    output = job.base.phase(current, state, name, args, self.state, os.environ.copy(),
                                            time.monotonic() + 30, seconds=times[name])
                    self.assertEqual((output / "stdout.log").read_text(), "phase ran\n")
                    self.assertIs(current["phases"][name]["accepted_exit"], True)
                    self.assertIs(current["cleanup_safe"], True)

    def test_measure_keeps_available_roots_after_check_and_guard_codegen_failures(self):
        rows = self.request["stages"]["n16"]
        failed = {"n16-r4-check", "n16-guard"}
        statuses = {row["id"]: ("ERROR" if row["id"] in failed else "COMPLETE") for row in rows}
        for row in rows:
            if row["id"] in failed:
                run.dump(job.receipt_path(self.state, row), {"outcome": "ERROR", "cleanup_safe": True})
        journal = self.state / "composite-preflight.json"
        run.dump(journal, {"outcome": "ERROR", "cleanup_safe": True, "roots": statuses})
        run.dump(self.state / "setup.json", {"status": "READY", "tool": {"binaries": {}}})
        run.dump(self.state / "cbmc-build.json",
                 {"outcome": "COMPLETE", "cleanup_safe": True, "binaries": {"candidate": {}}})
        run.dump(self.state / "kani-regressions.json", {"outcome": "COMPLETE", "cleanup_safe": True})

        def execute(_state, row, *_args):
            result = rank.new_root(row) | {"outcome": "COMPLETE"}
            result["cbmc"]["verdict"] = "SUCCESS"
            run.dump(self.state / (row["id"] + ".json"), result)
            return result

        std, tool = self.state / "std", self.state / "tool"
        deadline = time.monotonic() + 600
        with (patch.object(job.shared, "identity"), patch.object(job.patch, "kani_ready", return_value=True),
              patch.object(job.base, "attest", return_value={"binaries": {}}),
              patch.object(job.tool_attestation, "_runtime_identity", side_effect=lambda receipt: receipt),
              patch.object(job, "execute", side_effect=execute) as measured):
            with self.assertRaisesRegex(ValueError, "roster did not match"):
                job.measure(self.state, std, tool, deadline, self.request, stage="n16")
            expected = [row["id"] for row in rows if row["id"] not in failed | {"n16-r4-replace"}]
            self.assertEqual([item.args[1]["id"] for item in measured.call_args_list], expected)
            for row in rows:
                if row["id"] in failed:
                    record = job.base.read_object(self.state / (row["id"] + ".json"))
                    self.assertEqual(record["reason"], "PREFLIGHT_CODEGEN_FAILED")
                    self.assertEqual(record["preflight"], job.goto.file_identity(job.receipt_path(self.state, row)))
            self.assertEqual(job.base.read_object(self.state / "n16-r4-replace.json")["reason"],
                             "LITERAL_CHECK_DID_NOT_SUCCEED")
            measured.reset_mock()
            for safe, roots in ((False, statuses), (True, statuses | {"n15-base": "COMPLETE"})):
                run.dump(journal, {"outcome": "ERROR", "cleanup_safe": safe, "roots": roots})
                with self.assertRaisesRegex(ValueError, "did not terminate safely"):
                    job.measure(self.state, std, tool, deadline, self.request, stage="n16")
            measured.assert_not_called()
