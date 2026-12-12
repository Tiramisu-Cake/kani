"""Synthetic N10 loop contract package binding projection tests; no Kani/native tools are run."""
import copy
from pathlib import Path
import unittest

import fallback_binding
import fallback_request as spec

ROWS = {row["id"]: row for row in spec.ROSTER}
LOOP, STEP, NO_SUFFIX, REFERENCE = (ROWS[name] for name in spec.SLOT_IDS)
PATHS = {"smallsort.rs": "library/core/src/slice/sort/shared/smallsort.rs",
         "n9_n10.rs": "library/core/src/slice/sort/shared/smallsort/verify/fallback_n8/n9_n10.rs"}
# The called instance as Kani names it (pretty, as in the locations of run 47744638023) and its v0 symbol (run
# 47762576246).
LOOP_FN = "slice::sort::shared::smallsort::insertion_sort_shift_left::<u64, for<'a, 'b> fn(&'a u64, &'b u64) -> bool>"
MANGLED_FN = ("_RINvNtNtNtNtCsiJswguF8PHc_4core5slice4sort6shared9smallsort25insertion_sort_shift_leftyFG0_RL1_yRL0_"
              "yEbEBa_")
GOTO_FN = "_RNvNtNtNtNtNtNtCsk1_4core5slice4sort6shared9smallsort6verify11fallback_n86n9_n1021n10_fallback_original"
DFCC_FLAGS = ("--no-malloc-may-fail --apply-loop-contracts --loop-contracts-no-unwind "
              "--disable-loop-contracts-side-effect-check")
FULL = "core::slice::sort::shared::smallsort::insert_tail"


def stock(row, *, state="COMPLETE", stubs=None, verified_stubs=None, kind="Proof"):
    return {"state": state, "observations": [{
        "name": row["selector"],
        "json_pointer": "/harnesses/0",
        "fields": {
            "attributes.kind": kind,
            "attributes.kind.ProofForContract.target_fn": None,
            "contract.contracted_function_name": None,
            "attributes.stubs": [] if stubs is None else stubs,
            "attributes.verified_stubs": list(row["replace"]) if verified_stubs is None else verified_stubs,
        },
    }]}


def command(text):
    return f"[Kani] Running: `{text}`\n".encode()


def log(row=LOOP, *, root="root_fn", loop=None, enforce=False, contract_input="work/root.out",
        cbmc_input="work/root.out", duplicate_root=False, duplicate_dfcc=False):
    """The verbose commands of one Original root: the loop contract pass exactly when the row has loop contracts."""
    rows = [command(f"goto-cc --function {root} model.c -o work/root.out")]
    if duplicate_root:
        rows.append(command(f"goto-cc --function {root} model.c -o work/root.out"))
    if loop is None:
        loop = row["loop_contract"]["mode"] != "absent"
    if loop or enforce:
        flags = DFCC_FLAGS + (f" --enforce-contract '{FULL}'" if enforce else "")
        rows.append(command(f"goto-instrument --dfcc {root} {flags} {contract_input} {contract_input}"))
        if duplicate_dfcc:
            rows.append(command(f"goto-instrument --dfcc {root} {flags} {contract_input} {contract_input}"))
    rows.append(command(f"cbmc {cbmc_input} --verbosity 9 --json-ui"))
    return b"".join(rows)


def loop_properties(row, *, function=LOOP_FN, line=812, loop_id=f"{GOTO_FN}.0", step_statuses=None):
    """The CBMC loop contract properties of one instrumented head, as the regular output renders them."""
    mode = (row.get("loop_contract") or {}).get("mode", "absent")
    if mode == "absent":
        return []
    steps = step_statuses or (["FAILURE"] if mode == "step_control" else ["SUCCESS"])
    classes = [("loop_invariant_base", "SUCCESS"), ("loop_assigns", "SUCCESS"),
               *(("loop_invariant_step", status) for status in steps), ("loop_decreases", "SUCCESS"),
               ("loop_step_unwinding", "SUCCESS")]
    props = []
    for number, (cls, status) in enumerate(classes, 1):
        props.append({"id": f"{function}.{cls}.{number}", "class": cls, "status": status,
                      "description": fallback_binding.LOOP_DESCRIPTIONS[cls] + loop_id,
                      "location": f"{PATHS['smallsort.rs']}:{line}:9 in function {function}",
                      "source_coordinate": {"byte_start": 700 + number, "byte_end": 701 + number}})
    return props


def properties(row, **loop):
    """One native property per frozen non-loop anchor, plus the loop contract properties of the row."""
    props = []
    for number, item in enumerate(row["anchors"], 1):
        if item["class"] in spec.LOOP_CLASSES:
            continue
        function = item["function"] or "insert_tail::<u64, fn(&u64, &u64) -> bool>::{closure#3}"
        description = item["description"] or (
            "<() as verify :: " + item["marker"].replace("::", " :: ").replace("<T,F>", "< T, F >")
            + " begin, tail, is_less,)")
        if item["marker"] and "insert_tail_contract_len" in item["marker"]:
            description = "begin < tail && insert_tail_contract_len(begin, tail) > 1"
        props.append({"id": f"{function}.{item['class']}.{number}", "class": item["class"],
                      "status": item["status"], "description": description,
                      "location": f"{PATHS[item['file']]}:{item['lines'][0]}:5 in function {function}",
                      "source_coordinate": {"byte_start": number, "byte_end": number + 1}})
    return props + loop_properties(row, **loop)


class FallbackBindingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path("/tmp/fallback-root")
        self.cwd = self.root

    def project(self, row, output=None, exported=None, **kwargs):
        kwargs.setdefault("native_properties", properties(row))
        return fallback_binding.project(
            output if output is not None else log(row), b"",
            exported if exported is not None else stock(row), row, self.root, self.cwd, **kwargs)

    def test_loop_rows_bind_requires_post_loop_head_and_the_loop_pass(self):
        for row in (LOOP, NO_SUFFIX):
            with self.subTest(row=row["id"]):
                output = self.project(row)
                self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
                # The loop call edge stays a manual source.
                self.assertEqual(output["state"], "UNKNOWN")
                self.assertEqual(output["unbound_roles"], [{"role": "call_edge", "source": row["call_site"]}])
                self.assertEqual(output["call_site"]["static"]["line"], 815)
                self.assertEqual(output["contract_pass"], "LOOP_CONTRACTS")
                dfcc = output["anchors"]["goto_instrument_dfcc"]
                self.assertEqual((dfcc["harness_symbol"], dfcc["contract_symbol"]), ("root_fn", None))
                self.assertIn("--apply-loop-contracts", dfcc["argv"])
                located = output["native_property_anchors"]
                for name in ("replaced_safety_requires", "replaced_n8_requires", "replaced_n10_requires", "session",
                             "regions", "post"):
                    self.assertEqual(located["anchors"][name]["state"], "OBSERVED", name)
                loop = located["loop_contract"]
                self.assertEqual((loop["state"], loop["expected"], loop["loops"]), ("OBSERVED", "positive", 1))
                self.assertEqual(loop["classes"][f"{GOTO_FN}.0"]["loop_decreases"], ["SUCCESS"])
                self.assertEqual(located["write_set"]["state"], "NOT_REQUIRED")
                self.assertEqual(output["stubs"]["state"], "MATCH")

    def test_step_control_binds_the_one_failing_step_and_the_successful_base(self):
        output = self.project(STEP)
        self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        located = output["native_property_anchors"]
        failure = located["anchors"]["expected_failure"]
        self.assertEqual((failure["state"], failure["matches"][0]["status"]), ("OBSERVED", "FAILURE"))
        self.assertIn(spec.STEP_MARKER, failure["matches"][0]["description"].replace(" ", ""))
        self.assertEqual(located["loop_contract"]["state"], "OBSERVED")
        # Several generated step properties are allowed when exactly one of them fails.
        split = properties(STEP, step_statuses=["SUCCESS", "FAILURE", "SUCCESS"])
        output = self.project(STEP, native_properties=split)
        self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        failure = output["native_property_anchors"]["anchors"]["expected_failure"]
        self.assertEqual((failure["count"], failure["located_count"]), (1, 3))
        for statuses in (["FAILURE", "FAILURE"], ["SUCCESS"], ["SUCCESS", "SUCCESS"]):
            with self.subTest(steps=statuses):
                output = self.project(STEP, native_properties=properties(STEP, step_statuses=statuses))
                self.assertEqual(output["projection_state"], "UNKNOWN")
        # A failing base or measure is another failure than the frozen one.
        for cls in ("loop_invariant_base", "loop_decreases"):
            props = properties(STEP)
            next(prop for prop in props if prop["class"] == cls)["status"] = "FAILURE"
            with self.subTest(failing=cls):
                loop = self.project(STEP, native_properties=props)["native_property_anchors"]["loop_contract"]
                self.assertEqual(loop["state"], "UNKNOWN")

    def test_reference_has_no_contract_pass_and_no_loop_property(self):
        output = self.project(REFERENCE)
        self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        self.assertEqual(output["contract_pass"], "SKIPPED")
        self.assertIsNone(output["anchors"]["goto_instrument_dfcc"])
        self.assertEqual(output["native_property_anchors"]["loop_contract"]["state"], "ABSENT")
        # A loop pass or a loop property in the plain N10 means the annotation was compiled in.
        with_pass = self.project(REFERENCE, log(REFERENCE, loop=True))
        self.assertEqual((with_pass["projection_state"], with_pass["contract_pass"]), ("UNKNOWN", "UNEXPECTED"))
        with_props = self.project(REFERENCE, native_properties=properties(REFERENCE) + loop_properties(LOOP))
        self.assertEqual(with_props["native_property_anchors"]["loop_contract"]["state"], "UNKNOWN")
        self.assertEqual(with_props["projection_state"], "UNKNOWN")

    def test_loop_head_count_location_function_and_classes_fail_closed(self):
        self.assertEqual(self.project(LOOP, native_properties=properties(LOOP, function=MANGLED_FN))
                         ["projection_state"], "COMPLETE")
        base = properties(LOOP)
        second_head = properties(LOOP) + loop_properties(LOOP, loop_id=f"{GOTO_FN}.1")
        outside = properties(LOOP, line=764)
        late = properties(LOOP, line=828)
        other_fn = properties(LOOP, function="slice::sort::shared::smallsort::insertion_sort_shift_left_x::<u64>")
        closure_copy = base + loop_properties(LOOP, function=LOOP_FN + "::{closure#2}", loop_id=f"{GOTO_FN}.3")
        no_decreases = [prop for prop in base if prop["class"] != "loop_decreases"]
        no_exit = [prop for prop in base if prop["class"] != "loop_step_unwinding"]
        two_bases = base + [dict(next(prop for prop in base if prop["class"] == "loop_invariant_base"),
                                 id=f"{LOOP_FN}.loop_invariant_base.9")]
        failing = copy.deepcopy(base)
        next(prop for prop in failing if prop["class"] == "loop_invariant_step")["status"] = "FAILURE"
        unreachable = copy.deepcopy(base)
        next(prop for prop in unreachable if prop["class"] == "loop_decreases")["status"] = "UNREACHABLE"
        skipped = copy.deepcopy(base)
        next(prop for prop in skipped if prop["class"] == "loop_assigns")["status"] = "UNREACHABLE"
        self.assertEqual(self.project(LOOP, native_properties=skipped)["native_property_anchors"]["loop_contract"]
                         ["state"], "OBSERVED")
        without_assigns = [prop for prop in base if prop["class"] != "loop_assigns"]
        failed_assigns = copy.deepcopy(base)
        next(prop for prop in failed_assigns if prop["class"] == "loop_assigns")["status"] = "FAILURE"
        two_assigns = base + [dict(next(prop for prop in base if prop["class"] == "loop_assigns"),
                                   id=f"{LOOP_FN}.loop_assigns.9")]
        foreign = base + [dict(base[-1], **{"class": "loop_frees", "id": f"{LOOP_FN}.loop_frees.1"})]
        renamed = copy.deepcopy(base)
        next(prop for prop in renamed if prop["class"] == "loop_decreases")["description"] = "decreases"
        for name, props in (("two heads", second_head), ("before the loop", outside), ("after the loop", late),
                            ("other function", other_fn), ("closure copy", closure_copy),
                            ("no decreases", no_decreases), ("no exit check", no_exit), ("two bases", two_bases),
                            ("failing step", failing), ("unreachable measure", unreachable),
                            ("failing inclusion", failed_assigns), ("two inclusions", two_assigns),
                            ("no inclusion", without_assigns),
                            ("other loop class", foreign), ("other description", renamed)):
            with self.subTest(case=name):
                output = self.project(LOOP, native_properties=props)
                loop = output["native_property_anchors"]["loop_contract"]
                self.assertEqual(loop["state"], "UNKNOWN", loop)
                self.assertTrue(loop["problems"])
                self.assertEqual(output["projection_state"], "UNKNOWN")
        self.assertEqual(fallback_binding.loop_contract_binding([], None)["state"], "NOT_REQUIRED")
        missing = fallback_binding.loop_contract_binding([], LOOP["loop_contract"])
        self.assertEqual((missing["state"], missing["loops"]), ("UNKNOWN", 0))

    def test_loop_head_needs_the_four_classes_at_the_frozen_instance(self):
        def head(props):
            return self.project(LOOP, native_properties=props)["native_property_anchors"]["loop_contract"]["head"]

        base = properties(LOOP)
        self.assertEqual(head(base)["state"], "BOUND")
        self.assertEqual(head(properties(LOOP, function=MANGLED_FN))["state"], "BOUND")
        # Statuses do not decide the head: a failed step is still a bound head.
        failing = copy.deepcopy(base)
        next(prop for prop in failing if prop["class"] == "loop_invariant_step")["status"] = "FAILURE"
        self.assertEqual(head(failing)["state"], "BOUND")
        no_loop = [prop for prop in base if not prop["class"].startswith("loop_")]
        u32 = LOOP_FN.replace("<u64,", "<u32,")
        closure_only = no_loop + loop_properties(LOOP, function=LOOP_FN + "::{closure#2}")
        closure_v0 = MANGLED_FN.replace("_RINv", "_RNCINv", 1)
        for name, props in [("no loop property", no_loop),
                            *((f"no {cls}", [prop for prop in base if prop["class"] != cls])
                              for cls in spec.LOOP_HEAD_CLASSES),
                            ("other instance", properties(LOOP, function=u32)),
                            ("closure copy only", closure_only),
                            ("closure v0 symbol", properties(LOOP, function=closure_v0)),
                            ("nested item v0", properties(LOOP, function=MANGLED_FN.replace(
                                "25insertion_sort_shift_leftyFG0", "25insertion_sort_shift_left4kani", 1))),

                            ("outside the loop", properties(LOOP, line=764))]:
            with self.subTest(case=name):
                self.assertEqual(head(props)["state"], "NOT_BOUND")
                self.assertTrue(head(props)["problems"])
        # The frozen head next to another annotated loop: several heads, not an unbound one.
        for name, props in (("two heads", base + loop_properties(LOOP, loop_id=f"{GOTO_FN}.1")),
                            ("closure copy too", base + loop_properties(LOOP, function=LOOP_FN + "::{closure#2}",
                                                                        loop_id=f"{GOTO_FN}.3"))):
            with self.subTest(case=name):
                self.assertEqual(head(props)["state"], "SEVERAL_HEADS")
        # The step control has the same head; the plain reference has none to evaluate.
        self.assertEqual(self.project(STEP)["native_property_anchors"]["loop_contract"]["head"]["state"], "BOUND")
        self.assertNotIn("head", self.project(REFERENCE)["native_property_anchors"]["loop_contract"])

    def test_loop_pass_is_unique_joined_and_carries_the_loop_flags(self):
        for name, output in (("no pass", log(LOOP, loop=False)), ("two passes", log(LOOP, duplicate_dfcc=True)),
                             ("other input", log(LOOP, contract_input="work/other.out")),
                             ("enforce", log(LOOP, enforce=True)),
                             ("other root", log(LOOP).replace(b"--dfcc root_fn", b"--dfcc other_fn"))):
            with self.subTest(case=name):
                projected = self.project(LOOP, output)
                self.assertEqual(projected["projection_state"], "UNKNOWN")
                self.assertNotEqual(projected["contract_pass"], "LOOP_CONTRACTS")
                self.assertTrue(projected["gaps"])
        without_flag = log(LOOP).replace(b" --apply-loop-contracts", b"")
        self.assertEqual(self.project(LOOP, without_flag)["contract_pass"], "UNKNOWN")

    def test_anchor_status_line_label_class_or_ambiguity_fail_closed(self):
        base = properties(LOOP)
        index = next(i for i, prop in enumerate(base) if "N8Model" in prop["description"])
        for mutation in ({"status": "FAILURE"}, {"status": "UNREACHABLE"},
                         {"location": base[index]["location"].replace(":690:", ":688:")},
                         {"description": "begin < tail"}, {"id": "x.precondition.1", "class": "precondition"}):
            props = copy.deepcopy(base)
            props[index].update(mutation)
            with self.subTest(mutation=mutation):
                output = self.project(LOOP, native_properties=props)
                self.assertEqual(output["projection_state"], "UNKNOWN")
                self.assertNotEqual(output["native_property_anchors"]["anchors"]["replaced_n8_requires"]["state"],
                                    "OBSERVED")
        duplicate = self.project(LOOP, native_properties=base + [base[index]])
        self.assertEqual(duplicate["native_property_anchors"]["anchors"]["replaced_n8_requires"]["count"], 2)
        self.assertEqual(duplicate["projection_state"], "UNKNOWN")
        post = next(i for i, prop in enumerate(base) if prop["description"] == "N10_FALLBACK_ORIGINAL_POST")
        moved = copy.deepcopy(base)
        moved[post]["location"] = moved[post]["location"].replace(spec.ROOT_NAME, "n9_fallback_original")
        moved[post]["id"] = moved[post]["id"].replace(spec.ROOT_NAME, "n9_fallback_original")
        self.assertEqual(self.project(LOOP, native_properties=moved)["projection_state"], "UNKNOWN")
        # A property at the probe coordinate of the N10 requires does not bind it.
        shifted = copy.deepcopy(base)
        index = next(i for i, prop in enumerate(shifted) if "N10Model" in prop["description"])
        shifted[index]["location"] = shifted[index]["location"].replace(":707:", ":690:")
        self.assertEqual(self.project(LOOP, native_properties=shifted)["projection_state"], "UNKNOWN")

    def test_replace_full_path_is_exact_and_the_list_has_one_entry(self):
        self.assertTrue(all(row["replace"] == [FULL] for row in spec.ROSTER))
        for exported in ([FULL], ["core :: slice :: sort :: shared :: smallsort :: insert_tail"]):
            with self.subTest(exported=exported):
                output = self.project(LOOP, exported=stock(LOOP, verified_stubs=exported))
                self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        for exported in (["insert_tail"], ["core::slice::sort::shared::pivot::insert_tail"],
                         ["alloc::slice::insert_tail"], ["crate::" + FULL], [FULL + "_x"],
                         [FULL, FULL], [], None, FULL):
            with self.subTest(exported=exported):
                rejected = self.project(LOOP, exported=stock(LOOP, verified_stubs=exported)
                                        if exported is not None else stock(LOOP, verified_stubs=0))
                self.assertEqual(rejected["projection_state"], "UNKNOWN")
                self.assertEqual(rejected["stubs"]["state"], "GAP")
                self.assertTrue(any("Replace" in gap for gap in rejected["gaps"]), rejected["gaps"])
        ordinary = self.project(LOOP, exported=stock(LOOP, stubs=[{"original": "a", "replacement": "b"}]))
        self.assertEqual(ordinary["projection_state"], "UNKNOWN")

    def test_original_rejects_a_check_harness_and_keeps_observed_values(self):
        as_check = stock(LOOP, kind={"ProofForContract": {"target_fn": "insert_tail"}})
        rejected = self.project(LOOP, exported=as_check)
        self.assertTrue(any("ordinary stock Proof" in gap for gap in rejected["gaps"]))
        for output in (log(LOOP, duplicate_root=True), log(LOOP, enforce=True)):
            with self.subTest(log=output[-80:]):
                projected = self.project(LOOP, output)
                self.assertEqual(projected["command_binding_state"], "UNKNOWN")
                self.assertIsNotNone(projected["anchors"]["cbmc_prepared_input"])
        self.assertTrue(any("enforce-contract" in gap for gap in self.project(LOOP, log(LOOP, enforce=True))["gaps"]))

    def test_incomplete_capture_or_stock_keeps_coordinates_and_unknown_state(self):
        output = self.project(LOOP, capture_complete=False)
        self.assertEqual(output["state"], "UNKNOWN")
        self.assertEqual(output["command_coordinates"]["cbmc"]["line"], 3)
        self.assertIn("verbose command capture is incomplete or truncated", output["gaps"])
        incomplete = self.project(LOOP, exported=stock(LOOP, state="INCOMPLETE"))
        self.assertEqual(incomplete["projection_state"], "UNKNOWN")
        missing = self.project(LOOP, exported={})
        self.assertEqual(missing["state"], "UNKNOWN")
        direct = self.project(LOOP, exported=stock(LOOP)["observations"][0])
        self.assertEqual(direct["stock_state"], "COMPLETE")

    def test_cbmc_input_outside_root_or_work_directory_is_not_bound(self):
        output = self.project(REFERENCE, log(REFERENCE, cbmc_input="/tmp/elsewhere/root.out"))
        self.assertEqual(output["command_binding_state"], "UNKNOWN")
        self.assertIn("outside this root's temporary directory", " ".join(output["gaps"]))
        output = fallback_binding.project(log(REFERENCE, cbmc_input="/tmp/root.out"), b"", stock(REFERENCE),
                                          REFERENCE, Path("/tmp"), Path("/tmp/fallback-root"),
                                          native_properties=properties(REFERENCE))
        self.assertIn("outside this singleton's isolated work directory", " ".join(output["gaps"]))

    def test_invalid_role_rejected_and_result_is_bounded(self):
        with self.assertRaises(ValueError):
            fallback_binding.project(b"", b"", {}, LOOP | {"role": "Freeze"}, self.root, self.cwd)
        noisy = b"".join(command("noop " + ("x" * 3000)) for _ in range(40))
        long_props = properties(STEP)
        for prop in long_props:
            prop["description"] = "x" * 30000 if prop["class"] == "assertion" else prop["description"]
        long_props += [dict(long_props[-1], id=f"{LOOP_FN}.loop_step_unwinding.{n}", description="y" * 30000)
                       for n in range(2, 5)]
        output = self.project(STEP, noisy, native_properties=long_props)
        self.assertLessEqual(len(str(output).encode()), fallback_binding._MAX_RESULT_BYTES + 4096)
        self.assertEqual(output["state"], "UNKNOWN")
        self.assertIn("binding projection exceeded its bounded receipt size", output["gaps"])
        self.assertIn("loop_contract", output["native_property_anchors"])

    def test_command_parser_rejects_incomplete_duplicate_and_truncated_anchors(self):
        good = log(LOOP)
        cases = (
            good + b"[Kani] Running: `cbmc work/root.out --verbosity 9 --json-ui`",
            good + command("goto-cc --function root_fn --function other model.c -o work/root.out"),
            good + command("cbmc work/root.out --verbosity 9 --verbosity 8 --json-ui"),
            good + b"[Kani] Running: `goto-cc --function 'unterminated model.c -o work/root.out`\n",
        )
        for output in cases:
            with self.subTest(log=output[-120:]):
                self.assertEqual(self.project(LOOP, output)["state"], "UNKNOWN")
        argv = self.project(LOOP)
        self.assertIn("--function", argv["anchors"]["goto_cc_argv"])
        self.assertIn("--json-ui", argv["anchors"]["cbmc_argv"])

    def test_model_binding_is_not_required_here(self):
        self.assertTrue(all(row["n10_model"] is None for row in spec.ROSTER))
        self.assertEqual(fallback_binding.n10_model_binding([], None)["state"], "NOT_REQUIRED")
        with self.assertRaises(ValueError):
            fallback_binding.n10_model_binding([], "inactive")


if __name__ == "__main__":
    unittest.main()
