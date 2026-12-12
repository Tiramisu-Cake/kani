# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

from pathlib import Path
import tempfile
import time
import unittest

import goto_binary as gb
import goto_binding as gbind

SMALLSORT = "/home/runner/work/kani/kani/std/library/core/src/slice/sort/shared/smallsort.rs"
HARNESS = "_RNv_harness_n10_fallback_original"
FALLBACK = "_RNv_small_sort_fallback_u64"
LOOP = "_RNv_insertion_sort_shift_left_u64"
CLOSURE = "_RNv_insertion_sort_shift_left_u64_closure3"
INVARIANT = "_RNv_insertion_sort_shift_left_u64_closure0"
ALL = ("#spec_assigns", "#spec_decreases", "#spec_loop_invariant")


def leaf(text):
    return (text, [], {})


def loc(line, function, file=SMALLSORT, **extra):
    named = {"file": leaf(file), "line": leaf(str(line)), "function": leaf(function)}
    named.update({key: leaf(value) for key, value in extra.items()})
    return ("", [], named)


def sym(name):
    return ("symbol", [], {"identifier": leaf(name)})


def call(name, line, function):
    return {"kind": gb.FUNCTION_CALL, "location": loc(line, function),
            "code": ("code", [leaf("nil"), sym(name), leaf("arguments")], {"statement": leaf("function_call")})}


def clauses(keys):
    values = {"#spec_loop_invariant": ("and", [("typecast", [("side_effect", [sym(INVARIANT)], {})], {}),
                                               leaf("true")], {}),
              "#spec_assigns": ("", [sym(LOOP + "::tail"), sym(LOOP + "::remaining")], {}),
              "#spec_decreases": ("", [sym(LOOP + "::remaining")], {})}
    return {key: values[key] for key in keys}


def loop_body(name, keys, *, backward=True, extra=()):
    """A function whose loop head is the guard on :812 and whose latch carries `keys`."""
    latch = {"kind": gb.GOTO, "location": loc(812, name), "targets": [1] if backward else [2],
             "condition": ("notequal", [sym(name + "::tail")], clauses(keys))}
    return [
        {"kind": 13, "location": loc(795, name)},
        {"kind": 1, "location": loc(812, name), "target_number": 1, "condition": ("equal", [], {}), "targets": [2]},
        call("_RNv_insert_tail", 815, name),
        *extra,
        latch,
        {"kind": 9, "location": loc(826, name),
         "target_number": 2},
    ]


def program(*, keys=ALL, backward=True, closure_keys=(), called=(LOOP,), after=False):
    writer = gb.Writer()
    names = [HARNESS, FALLBACK, LOOP, CLOSURE, INVARIANT, "_RNv_insert_tail"]
    pretty = {HARNESS: "slice::sort::shared::smallsort::verify::fallback_n8::n9_n10::n10_fallback_original",
              FALLBACK: "core::slice::sort::shared::smallsort::small_sort_fallback::<u64, fn(&u64, &u64) -> bool>",
              LOOP: "core::slice::sort::shared::smallsort::insertion_sort_shift_left::<u64, fn(&u64, &u64) -> bool>",
              CLOSURE: "core::slice::sort::shared::smallsort::insertion_sort_shift_left::<u64, fn>::{closure#3}",
              INVARIANT: "core::slice::sort::shared::smallsort::insertion_sort_shift_left::<u64, fn>::{closure#0}",
              "_RNv_insert_tail": "core::slice::sort::shared::smallsort::insert_tail::<u64, fn>"}
    symbols = [{"name": name, "pretty_name": pretty[name], "type": ("code", [], {})} for name in names]
    symbols += [{"name": LOOP + "::tail", "type": ("pointer", [], {})}]
    extra = ()
    if after:
        symbols.append({"name": LOOP + "::__write_set_loop_0", "type": ("struct_tag", [], {})})
        extra = ({"kind": gb.ASSERT, "location": loc(812, LOOP, property_class="loop_invariant_base",
                                                       comment=f"Check invariant before entry for loop {LOOP}.0")},
                 {"kind": gb.ASSERT, "location": loc(815, LOOP, property_class="assigns", comment="Check that x")})
    writer.symbols(symbols)
    functions = [
        (HARNESS, [call(FALLBACK, 450, HARNESS), {"kind": 9, "location": loc(460, HARNESS)}]),
        (FALLBACK, [*(call(name, 257, FALLBACK) for name in called), {"kind": 9, "location": loc(259, FALLBACK)}]),
        (LOOP, loop_body(LOOP, keys, backward=backward, extra=extra)),
        (CLOSURE, loop_body(CLOSURE, closure_keys)),
        (INVARIANT, [{"kind": 9, "location": loc(797, INVARIANT)}]),
        ("_RNv_insert_tail", [{"kind": 9, "location": loc(700, "_RNv_insert_tail")}]),
    ]
    writer.functions(functions)
    return gb.parse(bytes(writer.out)), functions, pretty


def fixture_bytes(**kwargs):
    """The serialized bytes of `program(**kwargs)`."""
    captured = {}
    original = gb.parse

    def keep(data, **_):
        captured["data"] = bytes(data)
        return original(data)

    gb.parse = keep
    try:
        program(**kwargs)
    finally:
        gb.parse = original
    return captured["data"]


def render(functions, pretty, *, blank=True, bold=False):
    """Plain `--show-goto-functions` of CBMC 6.11.0: carets, a blank line, the header, instruction pairs."""
    out, number = [], 0
    for name, body in sorted(functions):
        out.append("^" * 44 + "\n" + ("\n" if blank else ""))
        header = f"{pretty[name]} /* {name} */\n"
        out.append(("\x1b[1m" + pretty[name] + "\x1b[0m" + f" /* {name} */\n") if bold else header)
        for item in body:
            fields = item["location"][2]
            out.append(f"        // {number} file {fields['file'][0]} line {fields['line'][0]} "
                       f"function {fields['function'][0]}\n")
            out.append("        " + {9: "END_FUNCTION", 1: "GOTO 1", 16: "CALL f()", 3: "ASSERT x"}.get(
                item["kind"], "SKIP") + "\n")
            number += 1
        out.append("\n")
    return "".join(out).encode()


class Binding(unittest.TestCase):
    def analyze(self, **kwargs):
        model, _, _ = program(**kwargs)
        return gbind.analyze(model, HARNESS, time.monotonic() + 30)

    def test_all_three_on_the_actual_latch_of_the_called_instance(self):
        record = self.analyze(closure_keys=ALL)
        self.assertEqual(record["classification"]["state"], "ALL_THREE_ON_ACTUAL_LATCH")
        self.assertEqual(record["called_from_small_sort_fallback"], [LOOP])
        self.assertEqual(record["spec_site_count"], 2)
        site = next(site for site in record["spec_sites"] if site["function"] == LOOP)
        self.assertEqual((site["backward"], site["loop_id"], site["keys"]), (True, f"{LOOP}.0", list(ALL)))
        self.assertEqual(site["target_location"]["line"], "812")
        invariant = site["clauses"]["#spec_loop_invariant"]["symbols"]
        self.assertEqual(invariant, [{"name": INVARIANT, "pretty": invariant[0]["pretty"], "function": True}])
        self.assertEqual(site["clauses"]["#spec_assigns"]["operand_count"], 2)
        self.assertEqual(record["classification"]["sites_outside_called_instance"], 1)
        roles = {item["function"]: item["role"] for item in record["functions"]}
        self.assertEqual(roles, {FALLBACK: "small_sort_fallback", LOOP: "called_insertion_sort_shift_left",
                                 CLOSURE: "other_insertion_sort_shift_left",
                                 INVARIANT: "other_insertion_sort_shift_left"})
        path = record["small_sort_fallback"][0]["path"]
        self.assertEqual([step["function"] for step in path], [HARNESS, FALLBACK])
        self.assertEqual(record["insertion_sort_callers"][0]["location"]["line"], "257")
        self.assertIn(INVARIANT, gbind.text_symbols(record))

    def test_other_places_of_the_comments(self):
        cases = {
            "forward goto": ({"keys": ALL, "backward": False}, "ONLY_ELSEWHERE_IN_CALLED_INSTANCE"),
            "closure copy only": ({"keys": (), "closure_keys": ALL}, "ONLY_OUTSIDE_CALLED_INSTANCE"),
            "two of three": ({"keys": ("#spec_loop_invariant", "#spec_decreases")},
                             "PARTIAL_OR_SEVERAL_ON_ACTUAL_LATCHES"),
            "nowhere": ({"keys": ()}, "NOT_FOUND"),
            "two instances": ({"called": (LOOP, CLOSURE)}, "CALLED_INSTANCE_NOT_UNIQUE"),
            "no instance": ({"called": ()}, "CALLED_INSTANCE_NOT_UNIQUE"),
        }
        for name, (kwargs, state) in cases.items():
            with self.subTest(name):
                self.assertEqual(self.analyze(**kwargs)["classification"]["state"], state)
        forward = self.analyze(keys=ALL, backward=False)
        self.assertEqual([site["backward"] for site in forward["spec_sites"]], [False])
        self.assertEqual(forward["classification"]["backward_sites"], 0)
        copy = self.analyze(keys=(), closure_keys=ALL)
        self.assertEqual([(site["reachable_from_harness"], site["called_by_called_instance"])
                          for site in copy["spec_sites"]], [(False, False)])
        both = self.analyze(closure_keys=ALL)
        self.assertEqual({site["function"]: site["reachable_from_harness"] for site in both["spec_sites"]},
                         {LOOP: True, CLOSURE: False})
        self.assertEqual(both["classification"]["sites_reachable_from_harness"], 1)

    def test_dfcc_traces_in_the_instance(self):
        record = self.analyze(keys=(), after=True)
        item = next(item for item in record["functions"] if item["function"] == LOOP)
        self.assertEqual(item["assert_classes"], {"assigns": 1, "loop_invariant_base": 1})
        self.assertEqual([row["class"] for row in item["loop_properties"]], ["loop_invariant_base"])
        self.assertEqual(item["loop_write_set_symbols"], [LOOP + "::__write_set_loop_0"])
        self.assertEqual(item["back_edges"][0]["spec"], [])

    def blocks(self, data, symbols, **kwargs):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "show.txt"
            path.write_bytes(data)
            return gbind.collect_blocks(path, symbols, time.monotonic() + 10, **kwargs)

    def test_text_blocks_in_the_cbmc_6_11_format(self):
        model, functions, pretty = program()
        record = gbind.analyze(model, HARNESS, time.monotonic() + 30)
        # Regression of the N14 parser: CBMC 6.11.0 prints a blank line between the carets and the header.
        for blank in (True, False):
            for bold in (False, True):
                with self.subTest(blank=blank, bold=bold):
                    text = self.blocks(render(functions, pretty, blank=blank, bold=bold), [LOOP, FALLBACK])
                    self.assertEqual([block["symbol"] for block in text["blocks"]], [LOOP, FALLBACK])
                    self.assertEqual(text["missing"], [])
                    loop = text["blocks"][0]
                    self.assertEqual(loop["display"], pretty[LOOP])
                    self.assertEqual(loop["instructions"], 5)
                    self.assertEqual(loop["source_lines"], ["795", "812", "815", "812", "826"])
                    self.assertTrue(text["source"]["complete"])
                    rows = gbind.cross_check(record, text)
                    states = {row["function"]: row["state"] for row in rows}
                    self.assertEqual((states[LOOP], states[FALLBACK]), ("MATCH", "MATCH"))
                    self.assertEqual(states[CLOSURE], "NO_TEXT_BLOCK")
        first = render(functions, pretty)
        cut = first.replace(b"line 815", b"line 816", 1)
        text = self.blocks(cut, [LOOP])
        self.assertEqual(gbind.cross_check(record, text)[1]["state"], "MISMATCH")

    def test_text_header_only_directly_after_carets(self):
        _, functions, pretty = program()
        data = render(functions, pretty).replace(b"^" * 44 + b"\n\n", b"^" * 44 + b"\nnoise\n", 1)
        first = sorted(functions)[0][0]
        text = self.blocks(data, [first])
        self.assertEqual(text["missing"], [first])
        text = self.blocks(render(functions, pretty) * 2, [LOOP])
        self.assertEqual((text["blocks"], text["ambiguous"]), ([], [LOOP]))
        text = self.blocks(render(functions, pretty), [LOOP], block_bytes=200)
        self.assertTrue(text["blocks"][0]["truncated"])
        self.assertEqual(text["blocks"][0]["instructions"], 5)
        text = self.blocks(render(functions, pretty), [LOOP], max_source=100)
        self.assertEqual((text["reason"], text["source"]["complete"]), ("TEXT_SOURCE_CAP", False))
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "show.txt"
            path.write_bytes(render(functions, pretty))
            self.assertEqual(gbind.collect_blocks(path, [LOOP], time.monotonic() - 1)["reason"], "TEXT_DEADLINE")

    def test_reader_check_against_the_raw_bytes(self):
        model, _, _ = program(closure_keys=ALL)
        record = gbind.analyze(model, HARNESS, time.monotonic() + 30)
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "before.out"
            path.write_bytes(fixture_bytes(closure_keys=ALL))
            check = gbind.reader_check(gb.read(path), path, record, time.monotonic() + 10)
            self.assertEqual((check["state"], check["reader_defect"]), ("CONSISTENT", False))
            self.assertEqual(check["raw_bytes"], dict.fromkeys(gbind.SPEC_KEYS, 1))
            self.assertEqual(check["instruction_sites"], dict.fromkeys(gbind.SPEC_KEYS, 2))
            self.assertTrue(all(check["string_table"].values()))
            # Chunks smaller than a key still count each occurrence once.
            self.assertEqual(gbind.raw_key_counts(path, time.monotonic() + 10, chunk=7), check["raw_bytes"])

            def state(symbols):
                writer = gb.Writer()
                writer.symbols(symbols)
                writer.functions([(HARNESS, [{"kind": 9, "location": loc(1, HARNESS)}])])
                path.write_bytes(bytes(writer.out))
                model = gb.read(path)
                return gbind.reader_check(model, path, gbind.analyze(model, HARNESS, time.monotonic() + 10),
                                          time.monotonic() + 10)

            plain = {"name": HARNESS, "type": ("code", [], {})}
            cases = {
                "STRINGS_WITHOUT_NAMED_SUBS": [plain, {"name": "x", "base_name": "#spec_assigns"}],
                "NAMED_SUBS_WITHOUT_INSTRUCTION_SITES": [plain, {"name": "x", "value": (
                    "goto", [], {"#spec_decreases": leaf("1")})}],
                "BYTES_WITHOUT_STRINGS": [plain, {"name": "x", "base_name": "y#spec_loop_invariant"}],
                "CONSISTENT": [plain],
            }
            for expected, symbols in cases.items():
                with self.subTest(expected):
                    result = state(symbols)
                    self.assertEqual(result["state"], expected)
                    self.assertEqual(result["reader_defect"], expected in (
                        "STRINGS_WITHOUT_NAMED_SUBS", "BYTES_WITHOUT_STRINGS"))

    def test_lines_over_64_kib_keep_the_line_numbers(self):
        _, functions, pretty = program()
        data = render(functions, pretty)
        marker = b"        CALL f()\n"
        long = data.replace(marker, b"        CALL f() // " + b"x" * 200000 + b"\n", 1)
        short, wide = self.blocks(data, [LOOP]), self.blocks(long, [LOOP])
        self.assertEqual(wide["source"]["lines"], short["source"]["lines"])
        self.assertEqual((wide["source"]["long_lines"], short["source"]["long_lines"]), (1, 0))
        self.assertEqual(wide["source"]["bytes"], len(long))
        self.assertEqual([row[0] for row in wide["blocks"][0]["lines"]],
                         [row[0] for row in short["blocks"][0]["lines"]])
        self.assertEqual(wide["blocks"][0]["instructions"], 5)
        self.assertEqual(self.blocks(data[:-1], [LOOP])["source"]["long_lines"], 0)

    def test_dfcc_messages(self):
        with tempfile.TemporaryDirectory() as folder:
            out, err = Path(folder) / "stdout.log", Path(folder) / "stderr.log"
            out.write_text(f"Instrumenting harness function '{HARNESS}'\nInstrumenting '{FALLBACK}'\n"
                           f"Instrumenting '{LOOP}'\nRemoving unused functions\n")
            err.write_text(f"\x1b[33mloop {LOOP}.0 does not have a contract, skipping instrumentation\x1b[0m\n")
            log = gbind.dfcc_log({"stdout": out, "stderr": err, "missing": Path(folder) / "none"}, [LOOP, CLOSURE])
        self.assertEqual(log["instrumented_functions"], 2)
        self.assertEqual(log["focus"][LOOP]["instrumented"], True)
        self.assertEqual(len(log["focus"][LOOP]["skipped_loop_warnings"]), 1)
        self.assertEqual(log["focus"][CLOSURE], {"instrumented": False, "skipped_loop_warnings": []})
        self.assertEqual([row["stream"] for row in log["lines"]], ["stdout", "stderr"])


if __name__ == "__main__":
    unittest.main()
