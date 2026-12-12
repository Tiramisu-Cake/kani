# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT

import time
import unittest

import goto_binary as gb


def leaf(text):
    return (text, [], {})


def location(line, function="f", file="/w/std/library/core/src/slice/sort/shared/smallsort.rs"):
    return ("", [], {"file": leaf(file), "line": leaf(str(line)), "function": leaf(function)})


def symbol(name):
    return ("symbol", [], {"identifier": leaf(name)})


def sample(*, spec=True, escape="plain"):
    writer = gb.Writer()
    writer.symbols([{"name": "f", "pretty_name": "f::<u64>", "type": ("code", [], {})},
                    {"name": "g", "pretty_name": f"g\\{escape}\x00x", "type": ("code", [], {})},
                    {"name": "f::tail", "type": ("pointer", [], {})}])
    named = {}
    if spec:
        named = {"#spec_loop_invariant": ("and", [symbol("inv"), leaf("true")], {}),
                 "#spec_assigns": ("", [symbol("f::tail"), symbol("f::remaining")], {}),
                 "#spec_decreases": ("", [symbol("f::remaining")], {})}
    call = ("code", [leaf("nil"), symbol("g"), leaf("arguments")], {"statement": leaf("function_call")})
    writer.functions([("f", [
        {"kind": 14, "location": location(800)},
        {"kind": 13, "location": location(812), "target_number": 1},
        {"kind": 16, "code": call, "location": location(815)},
        {"kind": 1, "location": location(812), "condition": ("notequal", [symbol("f::tail")], named),
         "targets": [1]},
        {"kind": 1, "location": location(826), "condition": leaf("true"), "targets": [2]},
        {"kind": 9, "location": location(830), "target_number": 2, "labels": ["end"]},
    ]), ("g", [{"kind": 9, "location": location(1, "g")}])])
    return bytes(writer.out)


class Reader(unittest.TestCase):
    def test_round_trip_keeps_comments_targets_and_calls(self):
        model = gb.parse(sample())
        self.assertEqual([name for name, _ in model.functions], ["f", "g"])
        body = dict(model.functions)["f"]
        self.assertEqual([item.type_name for item in body],
                         ["DECL", "ASSIGN", "FUNCTION_CALL", "GOTO", "GOTO", "END_FUNCTION"])
        self.assertEqual(gb.backward_gotos(body), [(3, 0, 1)])
        self.assertEqual(sorted(key for key in model.named(body[3].condition) if key.startswith("#spec")),
                         ["#spec_assigns", "#spec_decreases", "#spec_loop_invariant"])
        self.assertEqual(model.location(body[2].location)["line"], "815")
        self.assertEqual(model.named_value(model.subs(body[2].code)[1], "identifier"), "g")
        self.assertEqual(model.pretty_name("g"), "g\\plain\x00x")
        self.assertEqual(body[5].labels, ("end",))
        self.assertEqual(model.pretty_name("unknown"), "unknown")
        nodes = [model.ident(ref) for ref in model.walk(body[3].condition)]
        self.assertIn("and", nodes)
        self.assertEqual(len(model.sha256), 64)

    def test_shared_ireps_are_read_by_reference(self):
        data = sample()
        model = gb.parse(data)
        # One `f::remaining` symbol irep serves the assigns clause and the measure.
        names = [model.named_value(ref, "identifier") for ref in range(len(model.ireps))
                 if model.ident(ref) == "symbol"]
        self.assertEqual(names.count("f::remaining"), 1)

    def test_without_comments_there_is_no_spec(self):
        body = dict(gb.parse(sample(spec=False)).functions)["f"]
        self.assertFalse(any(key.startswith("#spec") for item in body for key in gb.parse(
            sample(spec=False)).named(item.condition)))

    def test_malformed_inputs_are_refused(self):
        good = sample()
        cases = {
            "magic": b"\x7fELF" + good[4:],
            "version": good[:4] + bytes([5]) + good[5:],
            "trailing": good + b"\x00",
            "truncated": good[:-3],
        }
        for name, data in cases.items():
            with self.subTest(name), self.assertRaises(gb.GotoBinaryError):
                gb.parse(data)
        writer = gb.Writer()
        writer.word(1)
        writer.word(0)
        writer.string_ref("x")
        writer.out += b"N"
        writer.string_ref("a")
        writer.word(1)
        writer.string_ref("y")
        writer.out += b"\x00S"
        with self.assertRaises(gb.GotoBinaryError):
            gb.parse(bytes(writer.out))
        writer = gb.Writer()
        writer.word(1)
        writer.word(0)
        writer.string_ref("x")
        writer.out += b"Q"
        with self.assertRaisesRegex(gb.GotoBinaryError, "not terminated"):
            gb.parse(bytes(writer.out))
        writer = gb.Writer()
        writer.word(1)
        writer.word(10 ** 9)
        with self.assertRaisesRegex(gb.GotoBinaryError, "exceeds the input size"):
            gb.parse(bytes(writer.out))

    def test_goto_to_unknown_target_and_duplicate_targets_are_refused(self):
        body = dict(gb.parse(sample()).functions)["f"]
        body[3].targets = (7,)
        with self.assertRaises(gb.GotoBinaryError):
            gb.backward_gotos(body)
        body[2].target_number = 1
        with self.assertRaises(gb.GotoBinaryError):
            gb.target_indices(body)

    def test_deadline_and_byte_cap(self):
        with self.assertRaises(TimeoutError):
            gb.parse(sample(), deadline=time.monotonic() - 1)
        import tempfile
        from pathlib import Path
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "x.out"
            path.write_bytes(sample())
            self.assertEqual(len(gb.read(path).functions), 2)
            with self.assertRaisesRegex(gb.GotoBinaryError, "byte cap"):
                gb.read(path, max_bytes=16)


if __name__ == "__main__":
    unittest.main()
