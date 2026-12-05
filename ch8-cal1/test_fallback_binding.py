"""Synthetic REV2 N8 lenform leaf and composition binding projection tests; no Kani/native tools are run."""
import copy
from pathlib import Path
import unittest

import fallback_binding
import fallback_request as spec

ROWS = {row["id"]: row for row in spec.ROSTER}
# The `r = 7` leaf is the Check fixture, the lean Original composition the Replace fixture.
TAIL, REPLACE, CONTROL = (ROWS[name] for name in (spec.leaf_id(7), spec.ORIGINAL_LEAN, spec.CONTROL_LEAN))
# The DFCC Check of the whole fallback is no longer measured; its compose row stays a Check fixture of the
# binding with its ensures, the replaced requires, a frame anchor and the write set.
FALLBACK_CHECK = spec.slot(
    "N8-FALLBACK-CHECK-LENFORM", spec.FALLBACK_CHECK, role="Check", check="small_sort_fallback",
    replace=[spec.REPLACE_TARGET], covers=["REV2_N8 fallback returns", *spec.FALLBACK_INPUT_COVERS],
    obligation="fallback_lenform_contract_check", assigns=True, geometry=spec.FALLBACK_GEOMETRY,
    gate=spec.AFTER_LEAVES, anchors=[
        spec.anchor("active_ensures", "smallsort.rs", (265, 276), marker="fallback_n8::N8Model<T,F>>::fallback_post("),
        *spec.LENFORM_REPLACED_REQUIRES,
        spec.harness("activation", 301, "REV2_N8_FALLBACK_CONTRACT_ACTIVE", function=spec.FALLBACK_CHECK),
        *spec.FRAME_ANCHORS,
    ])
CONTRACT = "core::slice::sort::shared::smallsort::insert_tail::<u64, fn(&u64, &u64) -> bool>"
PATHS = {"smallsort.rs": "library/core/src/slice/sort/shared/smallsort.rs",
         "fallback_n8.rs": "library/core/src/slice/sort/shared/smallsort/verify/fallback_n8.rs"}


def stock(row, *, state="COMPLETE", target=None, contract=CONTRACT, stubs=None, verified_stubs=None):
    check = row["check"] is not None
    kind = {"ProofForContract": {"target_fn": target or row["check"]}} if check else "Proof"
    return {"state": state, "observations": [{
        "name": row["selector"],
        "json_pointer": "/harnesses/0",
        "fields": {
            "attributes.kind": kind,
            "attributes.kind.ProofForContract.target_fn": (target or row["check"]) if check else None,
            "contract.contracted_function_name": contract if check else None,
            "attributes.stubs": [] if stubs is None else stubs,
            "attributes.verified_stubs": list(row["replace"]) if verified_stubs is None else verified_stubs,
        },
    }]}


def command(text):
    return f"[Kani] Running: `{text}`\n".encode()


def log(*, check=True, root="root_fn", dfcc=CONTRACT, contract_input="work/root.out",
        cbmc_input="work/root.out", duplicate_root=False, duplicate_dfcc=False):
    rows = [command(f"goto-cc --function {root} model.c -o work/root.out")]
    if duplicate_root:
        rows.append(command(f"goto-cc --function {root} model.c -o work/root.out"))
    if check:
        rows.append(command(f"goto-instrument --dfcc {root} --enforce-contract '{dfcc}' "
                            f"{contract_input} {contract_input}"))
        if duplicate_dfcc:
            rows.append(command(f"goto-instrument --dfcc {root} --enforce-contract '{dfcc}' "
                                f"{contract_input} {contract_input}"))
    rows.append(command(f"cbmc {cbmc_input} --verbosity 9 --json-ui"))
    return b"".join(rows)


def properties(row):
    """One native property per frozen anchor, plus a successful DFCC write-set check."""
    props = []
    for number, item in enumerate(row["anchors"], 1):
        function = item["function"] or "insert_tail::<u64, fn(&u64, &u64) -> bool>::{closure#3}"
        description = item["description"] or (
            "loop 0" if item["class"] == "unwind" else
            f"<() as verify :: fallback_n8 :: N8Model < T, F >> :: {item['marker'].split('::')[-1]} begin, tail")
        if item["marker"] and "insert_tail_contract_len" in item["marker"]:
            description = "begin < tail && insert_tail_contract_len(begin, tail) > 1"
        props.append({"id": f"{function}.{item['class']}.{number}", "class": item["class"],
                      "status": item["status"], "description": description,
                      "location": f"{PATHS[item['file']]}:{item['lines'][0]}:5 in function {function}",
                      "source_coordinate": {"byte_start": number, "byte_end": number + 1}})
    props.append({"id": "insert_tail.assigns.1", "class": "assigns", "status": "SUCCESS",
                  "description": "Check that *sift is assignable",
                  "location": f"{PATHS['smallsort.rs']}:719:13 in function insert_tail",
                  "source_coordinate": {"byte_start": 900, "byte_end": 901}})
    return props


class FallbackBindingTests(unittest.TestCase):
    def setUp(self):
        self.root = Path("/tmp/fallback-root")
        self.cwd = self.root

    def project(self, row, output=None, exported=None, **kwargs):
        kwargs.setdefault("native_properties", properties(row))
        return fallback_binding.project(
            output if output is not None else log(check=row["role"] == "Check"), b"",
            exported if exported is not None else stock(row), row, self.root, self.cwd, **kwargs)

    def test_leaf_check_binds_target_dfcc_ensures_frame_and_write_set(self):
        output = self.project(TAIL)
        self.assertEqual(output["command_binding_state"], "COMPLETE", output)
        self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        # The checked call is reached from the loop call site, whose edge stays a manual source.
        self.assertEqual(output["state"], "UNKNOWN")
        self.assertEqual(output["unbound_roles"], [{"role": "call_edge", "source": TAIL["call_site"]}])
        self.assertEqual(output["call_site"]["static"]["line"], 791)
        self.assertEqual(output["anchors"]["target_fn"], "insert_tail")
        self.assertEqual(output["anchors"]["goto_instrument_dfcc"]["contract_symbol"], CONTRACT)
        self.assertEqual(output["command_coordinates"]["dfcc"]["line"], 2)
        located = output["native_property_anchors"]
        self.assertEqual(located["write_set"]["state"], "OBSERVED")
        ensures = located["anchors"]["active_ensures"]
        self.assertEqual(ensures["matches"][0]["parsed_location"]["line"], 720)
        self.assertEqual(located["anchors"]["region"]["state"], "OBSERVED")
        self.assertEqual(output["stubs"]["expected_verified"], [])

    def test_replace_binds_replace_requires_and_goal_but_keeps_call_edge_unknown(self):
        output = self.project(REPLACE)
        self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        self.assertEqual(output["state"], "UNKNOWN")
        self.assertEqual(output["unbound_roles"], [{"role": "call_edge", "source": REPLACE["call_site"]}])
        self.assertEqual(output["call_site"]["state"], "UNKNOWN")
        self.assertEqual(output["call_site"]["static"]["line"], 791)
        self.assertEqual(output["call_site"]["manual_sources"]["prepared_goto"], str(self.root / "work/root.out"))
        self.assertIsNone(output["anchors"]["goto_instrument_dfcc"])
        anchors = output["native_property_anchors"]["anchors"]
        for name in ("replaced_safety_requires", "replaced_n8_requires", "activation", "regions", "post"):
            self.assertEqual(anchors[name]["state"], "OBSERVED", name)
        self.assertFalse(any(item["class"] == "unwind" for row in spec.ROSTER for item in row["anchors"]))
        self.assertEqual(output["stubs"]["actual_verified"], ["core::slice::sort::shared::smallsort::insert_tail"])
        self.assertEqual(output["stubs"]["state"], "MATCH")

    def test_composition_binds_lenform_requires_and_regions_at_shifted_coordinates(self):
        output = self.project(REPLACE)
        self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        anchors = output["native_property_anchors"]["anchors"]
        self.assertEqual(anchors["regions"]["state"], "OBSERVED")
        self.assertEqual(anchors["replaced_safety_requires"]["matches"][0]["parsed_location"]["line"], 686)
        self.assertEqual(anchors["replaced_n8_requires"]["matches"][0]["parsed_location"]["line"], 714)
        # A property at the rel7 coordinate of the N8 requires does not bind the lenform row.
        moved = properties(REPLACE)
        index = next(i for i, prop in enumerate(moved) if "tail_pre" in prop["description"])
        moved[index]["location"] = moved[index]["location"].replace(":714:", ":684:")
        self.assertEqual(self.project(REPLACE, native_properties=moved)["projection_state"], "UNKNOWN")
        control = self.project(CONTROL)
        self.assertEqual(control["projection_state"], "COMPLETE", control["gaps"])
        failure = control["native_property_anchors"]["anchors"]["multiplicity_failure"]
        self.assertEqual(failure["matches"][0]["description"], "REV2_N8_FALLBACK_LEAN_FULL_MULTIPLICITY")
        # The DFCC Check of the whole fallback binds its ensures, the replaced requires and its write set.
        check = self.project(FALLBACK_CHECK)
        self.assertEqual(check["projection_state"], "COMPLETE", check["gaps"])
        self.assertEqual(check["anchors"]["target_fn"], "small_sort_fallback")
        self.assertEqual(check["stubs"]["actual_verified"], [spec.REPLACE_TARGET])
        located = check["native_property_anchors"]
        self.assertEqual(located["anchors"]["active_ensures"]["matches"][0]["parsed_location"]["line"], 265)
        self.assertEqual(located["anchors"]["replaced_n8_requires"]["state"], "OBSERVED")
        self.assertEqual(located["write_set"]["state"], "OBSERVED")
        unwritten = [prop for prop in properties(FALLBACK_CHECK) if prop["class"] != "assigns"]
        self.assertEqual(self.project(FALLBACK_CHECK, native_properties=unwritten)["projection_state"], "UNKNOWN")

    def test_control_binds_the_failure_and_pre_corruption_successes(self):
        output = self.project(CONTROL)
        self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        self.assertIsNone(output["anchors"]["goto_instrument_dfcc"])
        failure = output["native_property_anchors"]["anchors"]["multiplicity_failure"]
        self.assertEqual(failure["matches"][0]["status"], "FAILURE")
        self.assertEqual(output["native_property_anchors"]["write_set"]["state"], "OBSERVED")

    def test_anchor_status_line_label_class_or_ambiguity_fail_closed(self):
        base = properties(REPLACE)
        index = next(i for i, prop in enumerate(base) if "tail_pre" in prop["description"])
        for mutation in ({"status": "FAILURE"}, {"status": "UNREACHABLE"},
                         {"location": base[index]["location"].replace(":714:", ":700:")},
                         {"description": "begin < tail"}, {"id": "x.precondition.1", "class": "precondition"}):
            props = copy.deepcopy(base)
            props[index].update(mutation)
            with self.subTest(mutation=mutation):
                output = self.project(REPLACE, native_properties=props)
                self.assertEqual(output["projection_state"], "UNKNOWN")
                self.assertNotEqual(output["native_property_anchors"]["anchors"]["replaced_n8_requires"]["state"],
                                    "OBSERVED")
        duplicate = self.project(REPLACE, native_properties=base + [base[index]])
        self.assertEqual(duplicate["native_property_anchors"]["anchors"]["replaced_n8_requires"]["count"], 2)
        self.assertEqual(duplicate["projection_state"], "UNKNOWN")
        post = next(i for i, prop in enumerate(base) if prop["description"] == "REV2_N8_FALLBACK_ORIGINAL_LEAN_POST")
        moved = copy.deepcopy(base)
        moved[post]["location"] = moved[post]["location"].replace(spec.ORIGINAL_LEAN, "n8_fallback_original_lenform")
        moved[post]["id"] = moved[post]["id"].replace(spec.ORIGINAL_LEAN, "n8_fallback_original_lenform")
        self.assertEqual(self.project(REPLACE, native_properties=moved)["projection_state"], "UNKNOWN")

    def test_check_write_set_is_required_and_must_succeed(self):
        props = [prop for prop in properties(TAIL) if prop["class"] != "assigns"]
        self.assertEqual(self.project(TAIL, native_properties=props)["native_property_anchors"]["write_set"]["state"],
                         "UNKNOWN")
        failed = properties(TAIL)
        failed[-1]["status"] = "FAILURE"
        self.assertEqual(self.project(TAIL, native_properties=failed)["projection_state"], "UNKNOWN")

    def test_replace_full_path_is_exact_and_the_list_has_one_entry(self):
        full = "core::slice::sort::shared::smallsort::insert_tail"
        self.assertEqual(REPLACE["replace"], [full])
        self.assertTrue(all(row["replace"] == ([] if row["gate"]["role"] == "leaf" else [full]) for row in spec.ROSTER))
        # The stock export of run 47534722252 wrote exactly this list; stringify whitespace is tolerated.
        for exported in ([full], ["core :: slice :: sort :: shared :: smallsort :: insert_tail"]):
            with self.subTest(exported=exported):
                output = self.project(REPLACE, exported=stock(REPLACE, verified_stubs=exported))
                self.assertEqual(output["projection_state"], "COMPLETE", output["gaps"])
        # The rel7 literal, a same-named function of another module, a longer path, and wrong lengths.
        for exported in (["insert_tail"], ["core::slice::sort::shared::pivot::insert_tail"],
                         ["alloc::slice::insert_tail"], ["crate::" + full], [full + "_x"],
                         [full, full], [full, "core::slice::sort::stable::insert_tail"], [], None, full):
            with self.subTest(exported=exported):
                rejected = self.project(REPLACE, exported=stock(REPLACE, verified_stubs=exported)
                                        if exported is not None else stock(REPLACE, verified_stubs=0))
                self.assertEqual(rejected["projection_state"], "UNKNOWN")
                self.assertEqual(rejected["stubs"]["state"], "GAP")
                self.assertTrue(any("Replace" in gap for gap in rejected["gaps"]), rejected["gaps"])
        self.assertFalse(fallback_binding.replace_paths_match(["insert_tail"], ["insert_tail"]))
        self.assertFalse(fallback_binding.replace_paths_match([full], [full, full]))

    def test_replace_list_and_targets_are_exact(self):
        for exported, reason in ((stock(REPLACE, verified_stubs=[]), "Replace"),
                                 (stock(REPLACE, verified_stubs=["insert_tail", "insert_tail"]), "Replace"),
                                 (stock(TAIL, verified_stubs=["insert_tail"]), "Replace"),
                                 (stock(TAIL, target="insertion_sort_shift_left"), "target_fn"),
                                 (stock(REPLACE, stubs=[{"original": "a", "replacement": "b"}]), "Replace")):
            row = TAIL if exported["observations"][0]["name"] == TAIL["selector"] else REPLACE
            output = self.project(row, exported=exported)
            self.assertEqual(output["projection_state"], "UNKNOWN")
            self.assertTrue(any(reason in gap for gap in output["gaps"]), output["gaps"])
        path = self.project(TAIL, exported=stock(TAIL, target="core::slice::sort::shared::smallsort::insert_tail"))
        self.assertEqual(path["projection_state"], "COMPLETE", path["gaps"])
        self.assertFalse(fallback_binding.check_target_matches("not_insert_tail", "insert_tail"))

    def test_missing_or_ambiguous_command_anchor_fails_closed_but_keeps_observed_values(self):
        for output in (log(duplicate_root=True), log(duplicate_dfcc=True),
                       log(contract_input="work/other.out"), log(dfcc="different_contract")):
            with self.subTest(log=output):
                projected = self.project(TAIL, output)
                self.assertEqual(projected["state"], "UNKNOWN")
                self.assertEqual(projected["command_binding_state"], "UNKNOWN")
                self.assertTrue(projected["gaps"])
                self.assertIsNotNone(projected["anchors"]["cbmc_prepared_input"])

    def test_original_rejects_enforce_contract_and_requires_ordinary_proof(self):
        enforce = log(check=True)
        rejected = self.project(CONTROL, enforce)
        self.assertEqual(rejected["projection_state"], "UNKNOWN")
        self.assertTrue(any("enforce-contract" in gap for gap in rejected["gaps"]))
        as_check = stock(TAIL)
        as_check["observations"][0]["name"] = CONTROL["selector"]
        rejected = self.project(CONTROL, exported=as_check)
        self.assertTrue(any("ordinary stock Proof" in gap for gap in rejected["gaps"]))

    def test_incomplete_capture_or_stock_keeps_coordinates_and_unknown_state(self):
        output = self.project(TAIL, capture_complete=False)
        self.assertEqual(output["state"], "UNKNOWN")
        self.assertEqual(output["command_coordinates"]["cbmc"]["line"], 3)
        self.assertIn("verbose command capture is incomplete or truncated", output["gaps"])
        incomplete = self.project(TAIL, exported=stock(TAIL, state="INCOMPLETE"))
        self.assertEqual(incomplete["state"], "UNKNOWN")
        self.assertEqual(incomplete["anchors"]["target_fn"], "insert_tail")
        missing = self.project(TAIL, exported={})
        self.assertEqual(missing["state"], "UNKNOWN")
        self.assertIsNone(missing["anchors"]["target_fn"])
        direct = self.project(TAIL, exported=stock(TAIL)["observations"][0])
        self.assertEqual(direct["stock_state"], "COMPLETE")

    def test_cbmc_input_outside_root_or_work_directory_is_not_bound(self):
        output = self.project(TAIL, log(cbmc_input="/tmp/elsewhere/root.out"))
        self.assertEqual(output["command_binding_state"], "UNKNOWN")
        self.assertIn("outside this root's temporary directory", " ".join(output["gaps"]))
        output = fallback_binding.project(log(cbmc_input="/tmp/root.out"), b"", stock(TAIL), TAIL, Path("/tmp"),
                                          Path("/tmp/fallback-root"), native_properties=properties(TAIL))
        self.assertIn("outside this singleton's isolated work directory", " ".join(output["gaps"]))

    def test_invalid_role_rejected_and_result_is_bounded(self):
        with self.assertRaises(ValueError):
            fallback_binding.project(b"", b"", {}, TAIL | {"role": "Freeze"}, self.root, self.cwd)
        noisy = b"".join(command("noop " + ("x" * 3000)) for _ in range(40))
        long_props = properties(CONTROL)
        assigns = next(prop for prop in long_props if prop["class"] == "assigns")
        long_props += [dict(assigns, id=f"insert_tail.assigns.{n}") for n in range(2, 5)]
        for prop in long_props:
            prop["description"] = prop["description"] if prop["class"] != "assigns" else "x" * 30000
        output = self.project(CONTROL, noisy, native_properties=long_props)
        self.assertLessEqual(len(str(output).encode()), fallback_binding._MAX_RESULT_BYTES + 4096)
        self.assertEqual(output["state"], "UNKNOWN")
        self.assertIn("binding projection exceeded its bounded receipt size", output["gaps"])

    def test_command_parser_rejects_incomplete_duplicate_and_truncated_anchors(self):
        good = log()
        cases = (
            good + b"[Kani] Running: `cbmc work/root.out --verbosity 9 --json-ui`",
            good + command("goto-cc --function root_fn --function other model.c -o work/root.out"),
            good + command("cbmc work/root.out --verbosity 9 --verbosity 8 --json-ui"),
            good + b"[Kani] Running: `goto-cc --function 'unterminated model.c -o work/root.out`\n",
        )
        for output in cases:
            with self.subTest(log=output[-120:]):
                self.assertEqual(self.project(TAIL, output)["state"], "UNKNOWN")
        argv = self.project(TAIL)
        self.assertIn("--function", argv["anchors"]["goto_cc_argv"])
        self.assertIn("--json-ui", argv["anchors"]["cbmc_argv"])


if __name__ == "__main__":
    unittest.main()
