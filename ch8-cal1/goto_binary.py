# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Read a CBMC GOTO binary (format version 6) without CBMC, keeping the comment ireps.

`goto-instrument --show-goto-functions` prints neither the plain nor the JSON form of the `#spec_*` comments that a
loop contract leaves on the guard of its latch, so the binding of `#spec_loop_invariant`, `#spec_assigns` and
`#spec_decreases` is read from the binary itself. The layout follows `write_goto_binary.cpp` and
`irep_serialization.cpp` of CBMC 6.11.0 (`820ff0f555`): the magic, the version word, the symbol table and the goto
functions, every irep and string by reference number, and nothing after the last function. The reader is iterative,
has a byte cap and a deadline, and refuses any input that does not end exactly after the last function.
"""

import hashlib
import time

MAGIC = b"\x7fGBF"
VERSION = 6
MAX_BYTES = 512 * 1024 * 1024
DEADLINE_STRIDE = 4096
NIL_TARGET = 2 ** 32 - 1  # `instructiont::nil_target` is `std::numeric_limits<unsigned>::max()`.

INSTRUCTION_TYPES = (
    "NO_INSTRUCTION_TYPE", "GOTO", "ASSUME", "ASSERT", "OTHER", "SKIP", "START_THREAD", "END_THREAD", "LOCATION",
    "END_FUNCTION", "ATOMIC_BEGIN", "ATOMIC_END", "SET_RETURN_VALUE", "ASSIGN", "DECL", "DEAD", "FUNCTION_CALL",
    "THROW", "CATCH", "INCOMPLETE_GOTO",
)
GOTO, ASSERT, FUNCTION_CALL = 1, 3, 16


class GotoBinaryError(ValueError):
    pass


class Instruction:
    __slots__ = ("code", "location", "kind", "condition", "target_number", "targets", "labels")

    def __init__(self, code, location, kind, condition, target_number, targets, labels):
        self.code, self.location, self.kind, self.condition = code, location, kind, condition
        self.target_number, self.targets, self.labels = target_number, targets, labels

    @property
    def type_name(self):
        return INSTRUCTION_TYPES[self.kind] if self.kind < len(INSTRUCTION_TYPES) else f"TYPE_{self.kind}"


class Model:
    """The decoded ireps (`id`, subs, flattened named subs) and strings, the symbols and the functions in file
    order. Every irep reference is an index into `ireps`."""

    def __init__(self, data_sha256, size, strings, ireps, symbols, functions):
        self.sha256, self.bytes = data_sha256, size
        self.strings, self.ireps = strings, ireps
        self.symbols = symbols
        self.functions = functions
        self.symbol_index = {symbol["name"]: symbol for symbol in symbols}

    def ident(self, ref):
        return self.strings[self.ireps[ref][0]]

    def subs(self, ref):
        return self.ireps[ref][1]

    def named(self, ref):
        flat = self.ireps[ref][2]
        return {self.strings[flat[i]]: flat[i + 1] for i in range(0, len(flat), 2)}

    def named_value(self, ref, key):
        """The id of the named sub `key`, or None."""
        child = self.named(ref).get(key)
        return None if child is None else self.ident(child)

    def location(self, ref):
        fields = {}
        for key in ("file", "line", "column", "function", "property_class", "comment"):
            value = self.named_value(ref, key)
            if value:
                fields[key] = value
        return fields

    def pretty_name(self, name):
        symbol = self.symbol_index.get(name)
        return (symbol or {}).get("pretty_name") or name

    def walk(self, ref, *, limit=200000):
        """Iterate the references below `ref` in pre-order, comments included, at most `limit` nodes."""
        stack, seen = [ref], 0
        while stack and seen < limit:
            node = stack.pop()
            seen += 1
            yield node
            _, subs, flat = self.ireps[node]
            stack.extend(reversed([flat[i + 1] for i in range(0, len(flat), 2)]))
            stack.extend(reversed(subs))


def read(path, *, deadline=None, max_bytes=MAX_BYTES):
    with open(path, "rb") as stream:
        data = stream.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise GotoBinaryError("GOTO binary exceeds the byte cap")
    return parse(data, deadline=deadline)


def parse(data, *, deadline=None):
    data = bytes(data)
    size = len(data)
    if data[:4] != MAGIC:
        raise GotoBinaryError("not a GOTO binary with the 0x7f GBF magic")
    pos = 4
    strings, string_known = [], []
    ireps = []
    ticks = 0

    def check_clock():
        if deadline is not None and time.monotonic() >= deadline:
            raise TimeoutError("GOTO binary read deadline")

    def word():
        nonlocal pos
        result = shift = 0
        while True:
            if pos >= size:
                raise GotoBinaryError("unexpected end of input in a number")
            byte = data[pos]
            pos += 1
            result |= (byte & 0x7F) << shift
            if not byte & 0x80:
                return result
            shift += 7
            if shift >= 64:
                raise GotoBinaryError("input number too large")

    def gb_string():
        nonlocal pos
        out = bytearray()
        while True:
            end = data.find(b"\x00", pos)
            if end < 0:
                raise GotoBinaryError("unterminated string")
            escape = data.find(b"\\", pos, end)
            if escape < 0:
                out += data[pos:end]
                pos = end + 1
                return out.decode("utf-8", errors="surrogateescape")
            out += data[pos:escape]
            if escape + 1 >= size:
                raise GotoBinaryError("unterminated escape")
            out.append(data[escape + 1])
            pos = escape + 2

    def string_ref():
        number = word()
        if number > size:
            # A bound against allocation from corrupt input, not a rule of the format: CBMC writes global string
            # numbers (`irep_idt::get_no()`), which stay far below the file size in practice.
            raise GotoBinaryError("string reference number exceeds the input size")
        if number >= len(strings):
            grow = number + 1 - len(strings)
            strings.extend([None] * grow)
            string_known.extend([False] * grow)
        if not string_known[number]:
            strings[number] = gb_string()
            string_known[number] = True
        return number

    def ensure(number):
        if number > size:
            raise GotoBinaryError("irep reference number exceeds the input size")
        if number >= len(ireps):
            ireps.extend([None] * (number + 1 - len(ireps)))

    def reference():
        """`irep_serializationt::reference_convert` without recursion: frames are [ref, id, subs, named, phase,
        attach], where `attach` is None for a sub and the name number for a named sub of the parent."""
        nonlocal pos, ticks
        number = word()
        ensure(number)
        if ireps[number] is not None:
            return number
        stack = [[number, string_ref(), [], [], 0, None]]
        while True:
            frame = stack[-1]
            if pos >= size:
                raise GotoBinaryError("unexpected end of input in an irep")
            marker = data[pos]
            if marker in (0x53, 0x4E, 0x43):  # 'S', 'N', 'C'
                phase = {0x53: 0, 0x4E: 1, 0x43: 2}[marker]
                if phase < frame[4]:
                    raise GotoBinaryError("irep subs out of order")
                frame[4] = phase
                pos += 1
                name = None if phase == 0 else string_ref()
                child = word()
                ensure(child)
                if ireps[child] is not None:
                    if name is None:
                        frame[2].append(child)
                    else:
                        frame[3].extend((name, child))
                    continue
                stack.append([child, string_ref(), [], [], 0, name])
                continue
            if marker != 0:
                raise GotoBinaryError("irep not terminated")
            pos += 1
            stack.pop()
            if ireps[frame[0]] is not None:
                raise GotoBinaryError("irep id read twice")
            ireps[frame[0]] = (frame[1], tuple(frame[2]), tuple(frame[3]))
            ticks += 1
            if ticks % (DEADLINE_STRIDE * 16) == 0:
                check_clock()
            if not stack:
                return number
            parent = stack[-1]
            if frame[5] is None:
                parent[2].append(frame[0])
            else:
                parent[3].extend((frame[5], frame[0]))

    version = word()
    if version != VERSION:
        raise GotoBinaryError(f"unsupported GOTO binary version {version}")

    symbols = []
    for index in range(word()):
        if index % DEADLINE_STRIDE == 0:
            check_clock()
        type_ref, value_ref, location_ref = reference(), reference(), reference()
        name, module, base_name, mode, pretty_name = (string_ref() for _ in range(5))
        word()  # former ordering
        flags = word()
        symbols.append({"name": strings[name], "module": strings[module], "base_name": strings[base_name],
                        "mode": strings[mode], "pretty_name": strings[pretty_name], "type": type_ref,
                        "value": value_ref, "location": location_ref, "flags": flags})

    functions = []
    for index in range(word()):
        if index % 64 == 0:
            check_clock()
        name = gb_string()
        instructions = []
        for _ in range(word()):
            code, location = reference(), reference()
            kind = word()
            condition = reference()
            target_number = word()
            targets = tuple(word() for _ in range(word()))
            labels = tuple(strings[string_ref()] for _ in range(word()))
            instructions.append(Instruction(code, location, kind, condition, target_number, targets, labels))
        functions.append((name, instructions))
    if pos != size:
        raise GotoBinaryError(f"{size - pos} trailing bytes after the last function")
    if any(item is None for item in ireps):
        raise GotoBinaryError("an irep reference number was never defined")
    return Model(hashlib.sha256(data).hexdigest(), size, strings, ireps, symbols, functions)


def target_indices(instructions):
    """Instruction index of each target number of one function; a duplicate number is an error, as in CBMC."""
    index = {}
    for position, instruction in enumerate(instructions):
        if instruction.target_number != NIL_TARGET:
            if instruction.target_number in index:
                raise GotoBinaryError("duplicate target number")
            index[instruction.target_number] = position
    return index


def backward_gotos(instructions):
    """`(index, loop_number, target index)` of every backward GOTO, numbered like `compute_loop_numbers`: within one
    function, instruction order equals location order, so a target at or before the GOTO is a back edge."""
    index = target_indices(instructions)
    result, number = [], 0
    for position, instruction in enumerate(instructions):
        if instruction.kind != GOTO:
            continue
        targets = []
        for target in instruction.targets:
            if target not in index:
                raise GotoBinaryError("GOTO to an unknown target number")
            targets.append(index[target])
        if any(target <= position for target in targets):
            result.append((position, number, min(targets)))
            number += 1
    return result


# --- Writer for tests ------------------------------------------------------------------------------------------
class Writer:
    """Write the same format, sharing equal ireps and strings, so the reader can be tested without CBMC. An irep is
    `(id, [subs], {name: irep})`; a name starting with `#` is written as a named sub, as `irept` does."""

    def __init__(self):
        self.out = bytearray(MAGIC)
        self.strings, self.ireps = {}, {}
        self.word(VERSION)

    def word(self, value):
        while True:
            byte = value & 0x7F
            value >>= 7
            if value == 0:
                self.out.append(byte)
                return
            self.out.append(byte | 0x80)

    def gb_string(self, text):
        for byte in text.encode("utf-8"):
            if byte in (0, 0x5C):
                self.out.append(0x5C)
            self.out.append(byte)
        self.out.append(0)

    def string_ref(self, text):
        if text in self.strings:
            self.word(self.strings[text])
            return
        self.strings[text] = len(self.strings)
        self.word(self.strings[text])
        self.gb_string(text)

    @staticmethod
    def key(irep):
        ident, subs, named = irep
        return (ident, tuple(Writer.key(sub) for sub in subs),
                tuple(sorted((name, Writer.key(value)) for name, value in named.items())))

    def reference(self, irep):
        key = self.key(irep)
        if key in self.ireps:
            self.word(self.ireps[key])
            return
        self.ireps[key] = len(self.ireps)
        self.word(self.ireps[key])
        ident, subs, named = irep
        self.string_ref(ident)
        for sub in subs:
            self.out += b"S"
            self.reference(sub)
        for name in sorted(named):
            self.out += b"N"
            self.string_ref(name)
            self.reference(named[name])
        self.out.append(0)

    def symbols(self, rows):
        self.word(len(rows))
        for row in rows:
            for field in ("type", "value", "location"):
                self.reference(row.get(field, ("nil", [], {})))
            for field in ("name", "module", "base_name", "mode", "pretty_name"):
                self.string_ref(row.get(field, ""))
            self.word(0)
            self.word(row.get("flags", 0))

    def functions(self, rows):
        self.word(len(rows))
        for name, instructions in rows:
            self.gb_string(name)
            self.word(len(instructions))
            for item in instructions:
                self.reference(item.get("code", ("nil", [], {})))
                self.reference(item.get("location", ("nil", [], {})))
                self.word(item["kind"])
                self.reference(item.get("condition", ("true", [], {})))
                self.word(item.get("target_number", NIL_TARGET))
                self.word(len(item.get("targets", ())))
                for target in item.get("targets", ()):
                    self.word(target)
                self.word(len(item.get("labels", ())))
                for label in item.get("labels", ()):
                    self.string_ref(label)
