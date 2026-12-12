# Copyright Kani Contributors
# SPDX-License-Identifier: Apache-2.0 OR MIT
"""Join the composite roots to their specialized and instrumented GOTO models."""

import json
from pathlib import Path
import re
import sys
import time

import composite_request as spec
import cost_split_evidence as split
import fallback_request as prior
import goto_binary
import goto_binding as goto
import rank_split_evidence as rank
import request as shared
import run


RAW_SLICE = "ptr::slice_from_raw_parts_mut::<u64>"
SLICE_METADATA = "ptr::metadata::metadata::<[u64]>"
CONST_SLICE_PARTS = "ptr::metadata::from_raw_parts::<[u64], u64>"


def symbol(model, ref):
    return model.named_value(ref, "identifier") if model.ident(ref) == "symbol" else None


def unsigned_word(model, typ):
    return typ is not None and model.ident(typ) == "unsignedbv" and model.named_value(typ, "width") == "64"


def word_pointer(model, expr):
    return word_pointer_type(model, model.named(expr).get("type"))


def word_pointer_type(model, typ):
    if typ is None or model.ident(typ) != "pointer" or model.named_value(typ, "width") != "64":
        return False
    sub = model.subs(typ)
    return len(sub) == 1 and unsigned_word(model, sub[0])


def components(model, typ):
    if typ is None:
        return ()
    if model.ident(typ) == "struct_tag":
        tag = model.named_value(typ, "identifier")
        typ = model.symbol_index.get(tag, {}).get("type")
    if typ is None or model.ident(typ) != "struct":
        return ()
    fields = model.named(typ).get("components")
    return tuple((model.named_value(field, "name"), model.named(field).get("type"),
                  model.named_value(field, "#is_padding") == "1")
                 for field in model.subs(fields)) if fields is not None else ()


def slice_type(model, typ):
    fields = components(model, typ)
    return (len(fields) == 2 and fields[0][0] == "data" and fields[1][0] == "len"
            and not any(field[2] for field in fields)
            and word_pointer_type(model, fields[0][1]) and unsigned_word(model, fields[1][1]))


def same_type(model, left, right):
    return left is not None and right is not None and (
        left == right or (model.ident(left) == model.ident(right) == "struct_tag"
                          and model.named_value(left, "identifier") == model.named_value(right, "identifier"))
        or (slice_type(model, left) and slice_type(model, right))
        or (word_pointer_type(model, left) and word_pointer_type(model, right))
        or (unsigned_word(model, left) and unsigned_word(model, right)))


def rebuilt_slice(data, length):
    if data[0] == "slice_data" and length == ("slice_len", data[1]):
        return data[1]
    return None


def shape(model, ref, depth=0):
    result = {"kind": model.ident(ref)[:80]}
    for key in ("identifier", "value", "component_name"):
        value = model.named_value(ref, key)
        if value is not None:
            result[key] = value[:180]
    typ = model.named(ref).get("type")
    if typ is not None:
        result["type"] = (model.named_value(typ, "identifier") or model.ident(typ))[:100]
    children = model.subs(ref)
    if children and depth < 2:
        result["operands"] = [shape(model, child, depth + 1) for child in children[:4]]
    if len(children) > (4 if depth < 2 else 0):
        result["operands_truncated"] = True
    return result


class BindTrace:
    def __init__(self):
        self.input = None
        self.instructions = []
        self.seen = set()
        self.bytes = 0
        self.truncated = False

    def instruction(self, model, bodies, function, index):
        key = (function, index)
        if key in self.seen:
            return
        if len(self.seen) >= 32:
            self.truncated = True
            return
        self.seen.add(key)
        item = bodies[function][index]
        site = model.location(item.location)
        row = {"function": function[:180], "index": index, "kind": item.type_name,
               "location": {k: site[k][:200] for k in ("file", "line", "column") if k in site},
               "code": shape(model, item.code)}
        if item.type_name == "FUNCTION_CALL" and (callee := goto.callee(model, item)) is not None:
            row["callee"] = model.pretty_name(callee)[:200]
        size = len(json.dumps(row, ensure_ascii=False).encode("utf-8"))
        if self.bytes + size <= 6 * 1024:
            self.instructions.append(row)
            self.bytes += size
        else:
            self.truncated = True

    def rejected(self, exc):
        data = {"status": "REJECTED", "input": self.input, "error": f"{type(exc).__name__}: {exc}"[:512],
                "argument_chain": self.instructions[:], "truncated": self.truncated}
        while len(json.dumps(data, ensure_ascii=False, indent=2).encode("utf-8")) + 1 > spec.BIND_DIAGNOSTIC_BYTES:
            data["argument_chain"].pop()
            data["truncated"] = True
        return data


def local_written(model, lhs):
    while model.ident(lhs) == "member" and len(model.subs(lhs)) == 1:
        lhs, = model.subs(lhs)
    return symbol(model, lhs)


class Values:
    """Resolve local copies along every incoming GOTO edge, stopping at opaque values."""

    def __init__(self, model, bodies, function, deadline, *, trace=None, caller=None):
        self.model, self.bodies, self.function, self.deadline = model, bodies, function, deadline
        self.trace, self.caller = trace, caller
        self.instructions = bodies[function]
        self.predecessors = [[] for _ in self.instructions]
        targets = goto_binary.target_indices(self.instructions)
        for i, instr in enumerate(self.instructions):
            if instr.type_name == "GOTO":
                for target in instr.targets:
                    self.predecessors[targets[target]].append(i)
            condition = model.ident(instr.condition)
            terminates = (instr.type_name in ("END_FUNCTION", "SET_RETURN_VALUE", "THROW", "END_THREAD")
                          or (instr.type_name == "GOTO" and condition == "true")
                          or (instr.type_name == "ASSUME" and condition == "false"))
            if not terminates and i + 1 < len(self.instructions):
                self.predecessors[i + 1].append(i)

    def definitions(self, ref, before):
        name = symbol(self.model, ref)
        seen, found, pending = set(), set(), [before]
        while pending:
            after = pending.pop()
            if after in seen:
                continue
            seen.add(after)
            if time.monotonic() >= self.deadline:
                raise TimeoutError("GOTO definition search deadline")
            if after == 0:
                found.add(None)
            for index in self.predecessors[after]:
                stmt = self.instructions[index]
                operands = self.model.subs(stmt.code)
                if (stmt.type_name in ("ASSIGN", "DECL", "DEAD", "FUNCTION_CALL") and operands
                        and local_written(self.model, operands[0]) == name):
                    found.add(index)
                else:
                    pending.append(index)
        return found

    def value(self, ref, before, depth=0):
        shared.require(depth < 64, "GOTO value trace exceeds depth cap")
        model = self.model
        kind, children = model.ident(ref), model.subs(ref)

        def resolve(expr, at=before):
            return self.value(expr, at, depth + 1)

        if kind == "symbol":
            shared.require(symbol(model, ref) is not None, "GOTO symbol has no identifier")
            definitions = self.definitions(ref, before)
            if self.trace:
                for index in sorted(i for i in definitions if i is not None)[:4]:
                    self.trace.instruction(model, self.bodies, self.function, index)
            shared.require(len(definitions) == 1, "GOTO local has ambiguous or unavailable reaching definition")
            index, = definitions
            if index is None:
                return self.parameter(symbol(model, ref), depth)
            instr = self.instructions[index]
            operands = model.subs(instr.code)
            if symbol(model, operands[0]) is None:
                return ("projected_write", self.function, index)
            if instr.type_name == "FUNCTION_CALL":
                callee = goto.callee(model, instr)
                args = model.subs(operands[2])
                pretty = model.pretty_name(callee) if callee else ""
                if pretty == spec.OFFSET_MODEL:
                    shared.require(self.bodies.get(callee) and len(args) == 2
                                   and word_pointer(model, operands[0]) and word_pointer(model, args[0])
                                   and unsigned_word(model, model.named(args[1]).get("type")),
                                   "OffsetModel has no body or has an unexpected pointer or offset type")
                    return ("offset_model_call", resolve(args[0], index), resolve(args[1], index), index, callee)
                local_helper = re.fullmatch(r"(.*)::kani_force_fn_once(?:_with_args)?::<.+>", pretty)
                contract_identity = local_helper and local_helper[1] in (spec.INSERT_TAIL, spec.INSERT_TAIL.split("::<")[0])
                if ("::assignable" in pretty or contract_identity) and len(args) == 1 and self.identity_function(callee):
                    return resolve(args[0], index)
                if pretty == SLICE_METADATA and self.bodies.get(callee) and len(args) == 1:
                    owner = resolve(args[0], index)
                    if (owner[0] == "raw_slice" and slice_type(model, model.named(args[0]).get("type"))
                            and unsigned_word(model, model.named(operands[0]).get("type"))):
                        return ("slice_len", owner)
                if pretty == CONST_SLICE_PARTS and self.bodies.get(callee) and len(args) == 2:
                    if (word_pointer(model, args[0]) and unsigned_word(model, model.named(args[1]).get("type"))
                            and slice_type(model, model.named(operands[0]).get("type"))):
                        span = rebuilt_slice(*(resolve(arg, index) for arg in args))
                        if span is not None:
                            return span
                tag = ("raw_slice" if pretty == RAW_SLICE and self.bodies.get(callee)
                       and slice_type(model, model.named(operands[0]).get("type"))
                       else "call")
                return (tag, self.function, index)
            if instr.type_name in ("ASSIGN", "DECL") and len(operands) == 2:
                return resolve(operands[1], index)
            return ("uninitialized", self.function, index)
        if kind == "constant":
            typ = model.named(ref).get("type")
            raw = model.named_value(ref, "value") or ""
            if (typ is not None and model.ident(typ) in ("unsignedbv", "signedbv")
                    and re.fullmatch(r"[0-9A-Fa-f]+", raw)):
                return ("integer", int(raw, 16))
        if kind == "plus" and len(children) == 2 and word_pointer(model, ref):
            return ("u64_pointer_plus", *(resolve(expr) for expr in children))
        if kind == "address_of" and len(children) == 1:
            return ("address_of", self, children[0])
        if kind == "dereference" and len(children) == 1:
            address = resolve(children[0])
            if address[0] == "address_of":
                scope, at = self, before
                while scope is not address[1] and scope.caller is not None:
                    scope, at = scope.caller
                if scope is address[1]:
                    return scope.value(address[2], at, depth + 1)
        if kind == "typecast" and len(children) == 1:
            if same_type(model, model.named(ref).get("type"), model.named(children[0]).get("type")):
                return resolve(children[0])
        if kind == "struct":
            typ = model.named(ref).get("type")
            fields = components(model, typ)
            if fields and len(fields) == len(children) and all(
                    padding or same_type(model, field_type, model.named(expr).get("type"))
                    for (_, field_type, padding), expr in zip(fields, children)):
                members = tuple((name, resolve(expr)) for (name, _, padding), expr in zip(fields, children)
                                if not padding)
                if slice_type(model, typ) and (span := rebuilt_slice(members[0][1], members[1][1])) is not None:
                    return span
                return ("struct", members)
        if kind == "member" and len(children) == 1:
            owner = resolve(children[0])
            field = model.named_value(ref, "component_name") or ""
            if owner[0] == "struct":
                for name, value in owner[1]:
                    if name == field:
                        return value
            if owner[0] == "raw_slice" and slice_type(model, model.named(children[0]).get("type")):
                if field == "data" and word_pointer(model, ref):
                    return ("slice_data", owner)
                if field == "len" and unsigned_word(model, model.named(ref).get("type")):
                    return ("slice_len", owner)
        return ("expr", self.function, before, ref)

    def parameter(self, name, depth):
        if self.caller is None:
            return ("symbol", name)
        parent, index = self.caller
        typ = self.model.symbol_index.get(self.function, {}).get("type")
        params = self.model.named(typ).get("parameters") if typ is not None else None
        if params is not None:
            names = [self.model.named_value(p, "#identifier") for p in self.model.subs(params)]
            args = parent.arguments(index)
            if name and names.count(name) == 1 and len(names) == len(args):
                return parent.value(args[names.index(name)], index, depth + 1)
        return ("symbol", name)

    def identity_function(self, callee):
        model = self.model
        typ = model.symbol_index[callee]["type"]
        params = model.named(typ).get("parameters")
        if params is None or len(model.subs(params)) != 1 or callee not in self.bodies:
            return False
        param, = model.subs(params)
        name = model.named_value(param, "#identifier")
        body = Values(model, self.bodies, callee, self.deadline)
        results = [(i, model.subs(ins.code)) for i, ins in enumerate(body.instructions)
                   if ins.type_name == "SET_RETURN_VALUE"]
        return (name is not None and len(results) == 1 and len(results[0][1]) == 1
                and body.value(results[0][1][0], results[0][0]) == ("symbol", name))

    def arguments(self, index):
        operands = self.model.subs(self.instructions[index].code)
        shared.require(len(operands) == 3, "unexpected GOTO call operand layout")
        return self.model.subs(operands[2])


def at_unique_call(root, edges, function):
    path = []
    visited = set()
    while function != root.function:
        calls = [(caller, index) for caller, index, callee in edges if callee == function]
        shared.require(len(calls) == 1 and function not in visited and len(path) < 12,
                       "literal slice has no unique direct capture path from insert_tail")
        visited.add(function)
        (caller, index), = calls
        path.append((function, index))
        function = caller
    for function, index in reversed(path):
        if root.trace:
            root.trace.instruction(root.model, root.bodies, root.function, index)
        root = Values(root.model, root.bodies, function, root.deadline, trace=root.trace, caller=(root, index))
    return root


def input_identity(model):
    return {"sha256": model.sha256, "bytes": model.bytes}


def bind(source, harness, row, contracted, deadline, *, trace=None):
    model = goto_binary.read(source, deadline=deadline, max_bytes=spec.LIMITS["goto_bytes"])
    bodies = dict(model.functions)
    if trace:
        trace.input = input_identity(model)
    graph, root_edges = goto.call_graph(model, harness, deadline)
    shared.require(harness in bodies and not any(site["function"] in graph for site in goto.spec_sites(model, deadline)),
                   "wrong harness or unexpected loop clauses")
    if row["rank"] is None:
        loops = [(caller, i, target) for caller, i, target in root_edges if target
                 and model.pretty_name(target) == prior.LOOP_INSTANCE["pretty"]]
        shared.require(len(loops) == 1, "boundary root does not call the real u64 fn-pointer loop")
        caller, i, target = loops[0]
        if row["kind"] == "base":
            shared.require(model.pretty_name(caller).split("::<", 1)[0]
                           == "slice::sort::shared::smallsort::small_sort_fallback",
                           "base did not enter via the actual fallback")
        return {"input": input_identity(model), "loop_call": split.instruction_call(model, caller, bodies[caller], i, target)}

    calls = [(i, target) for caller, i, target in root_edges
             if caller == harness and target and model.pretty_name(target) == spec.INSERT_TAIL]
    shared.require(len(calls) == 1, "expected one direct insert_tail call on the exact fn-pointer specialization")
    (call, target), = calls
    if trace:
        trace.instruction(model, bodies, harness, call)
    root = Values(model, bodies, harness, deadline, trace=trace)
    arguments = root.arguments(call)
    b, tail, _ = arguments
    base, at = root.value(b, call), root.value(tail, call)
    shared.require(word_pointer(model, b) and word_pointer(model, tail)
                   and base[0] not in ("uninitialized", "projected_write")
                   and at[0] in ("offset_model_call", "u64_pointer_plus")
                   and at[1:3] == (base, ("integer", row["tail_offset"])),
                   "binary insert_tail tail is not B plus the required literal word offset")
    tail_binding = {"form": at[0]}
    if at[0] == "offset_model_call":
        tail_binding["call"] = split.instruction_call(model, harness, bodies[harness], at[3], at[4])
    subtree, edges = goto.call_graph(model, target, deadline)
    raw_calls = [(f, i, callee) for f, i, callee in edges
                 if callee and model.pretty_name(callee) == RAW_SLICE
                 and split.in_source(model.location(bodies[f][i].location), "smallsort.rs", *spec.MODIFIES_LINES)]
    shared.require(len(raw_calls) == 1, "no unique raw slice construction at the active literal clause")
    (caller, index, raw_callee), = raw_calls
    if trace:
        trace.instruction(model, bodies, caller, index)
    values = Values(model, bodies, caller, deadline, trace=trace)
    data, length = values.arguments(index)
    shared.require(word_pointer(model, data) and unsigned_word(model, model.named(length).get("type"))
                   and values.value(length, index) == ("integer", row["modifies_len"]),
                   "binary literal modifies length does not match rank plus one")
    span = ("raw_slice", caller, index)

    if row["kind"] == "replace":
        writes = [(f, i, callee) for f, i, callee in edges if callee
                  and "kani::internal::write_any_" in model.pretty_name(callee)]
        shared.require(len(writes) == 1 and writes[0][0] == caller
                       and model.pretty_name(writes[0][2]) == "kani::internal::write_any_slice::<u64>",
                       "Replace has a missing, additional or different write-any target")
        _, consumer, receiver = writes[0]
        if trace:
            trace.instruction(model, bodies, caller, consumer)
        arg, = values.arguments(consumer)
        shared.require(values.value(arg, consumer) == span, "Replace does not use the bound raw slice for havoc")
        assigns = None
    else:
        scoped = [(i, callee) for f, i, callee in edges if f == caller and callee == contracted]
        shared.require(contracted in subtree and len(scoped) == 1, "literal region and Check wrapper are disconnected")
        (consumer, receiver), = scoped
        if trace:
            trace.instruction(model, bodies, caller, consumer)
        args = values.arguments(consumer)
        shared.require(args and values.value(args[-1], consumer) == ("struct", (("0", span),)),
                       "Check wrapper does not receive the bound literal slice in its one-field modifies tuple")
        typ = model.symbol_index[contracted]["type"]
        assigns = model.named(typ).get("#spec_assigns")
        shared.require(assigns is not None and any(
            symbol(model, ref) == "__CPROVER_object_upto" for ref in model.walk(assigns)),
            "the contracted wrapper has no object-upto assigns target")
        assigns = len(model.subs(assigns))

    checked = at_unique_call(root, root_edges, caller)
    shared.require(checked.value(data, index) == base,
                   "literal slice uses a different base from the actual insert_tail call")

    return {"input": input_identity(model), "element_bytes": spec.BYTE_WIDTH,
            "tail_offset": row["tail_offset"], "tail_binding": tail_binding, "modifies_words": row["modifies_len"],
            "modifies_bytes": row["modifies_len"] * spec.BYTE_WIDTH,
            "insertion_call": split.instruction_call(model, harness, bodies[harness], call, target),
            "literal_slice_call": split.instruction_call(model, caller, bodies[caller], index, raw_callee),
            "literal_slice_base_matches_insert_tail": True,
            "literal_slice_consumer": split.instruction_call(model, caller, bodies[caller], consumer, receiver),
            "check_assigns_targets": assigns}


def inspect_frame(source, harness, contracted, deadline):
    model = goto_binary.read(source, deadline=deadline, max_bytes=spec.LIMITS["goto_bytes"])
    bodies = dict(model.functions)
    wrapped = contracted + "_wrapped_for_contract_checking"
    graph, edges = goto.call_graph(model, harness, deadline)
    shared.require(contracted in graph and any(f == contracted and target == wrapped for f, _, target in edges),
                   "DFCC output is missing the actual wrapped Check body")
    reachable, _ = goto.call_graph(model, wrapped, deadline)
    sites = []
    for function in (wrapped, "memcpy"):
        if function not in reachable:
            continue
        for index, instr in enumerate(bodies.get(function, ())):
            location = model.location(instr.location)
            comment = location.get("comment", "")
            from_body = function == wrapped and split.in_source(location, "smallsort.rs", *spec.BODY_LINES)
            from_copy = (function == "memcpy" and location.get("file") == "<builtin-library-memcpy>"
                         and comment.startswith("Check that array_replace("))
            if instr.kind == goto_binary.ASSERT and location.get("property_class") == "assigns" and comment:
                if from_body or from_copy:
                    sites.append({"function": function, "index": index, "location": location,
                                  "call_path": goto.path_to(model, reachable, function)})
    shared.require(sites, "DFCC output has no bound assigns assertions for insertion writes")
    return {"input": input_identity(model), "function": wrapped, "assigns_count": len(sites), "sites": sites}


def check_inventory(items, exit_code, row, frame):
    result = split.property_inventory(items, exit_code, row)
    sites = {(site["location"]["file"], site["location"]["line"], site["location"]["comment"])
             for site in frame["sites"]}
    frame_properties = []
    for envelope in items:
        for prop in envelope.get("result", []):
            loc = prop.get("sourceLocation") or {}
            signature = (loc.get("file"), loc.get("line"), prop["description"])
            if split.property_class(prop["property"]) == "assigns" and signature in sites:
                frame_properties.append({"property": prop["property"], "status": prop["status"]})
    result["bound_frame_properties"] = frame_properties[:16]
    result["bound_frame_successes"] = sum(p["status"] == "SUCCESS" for p in frame_properties)
    return result


def main():
    action, output, seconds, *args = sys.argv[1:]
    deadline = time.monotonic() + float(seconds)
    if action == "bind":
        source, harness, root, contracted = args
        row = next(row for row in spec.roster(spec.frozen_request()) if row["id"] == root)
        trace = BindTrace()
        try:
            data = bind(Path(source), harness, row, contracted, deadline, trace=trace)
        except Exception as exc:
            try:
                run.dump(Path(output), trace.rejected(exc))
            except OSError as diagnostic_error:
                print(f"could not write bind diagnostic: {diagnostic_error}", file=sys.stderr)
            raise
    elif action == "frame":
        source, harness, contracted = args
        data = inspect_frame(Path(source), harness, contracted, deadline)
    elif action == "cbmc":
        source, root, context, code, complete = args
        row = next(row for row in spec.roster(spec.frozen_request()) if row["id"] == root)
        parser = None
        if row["kind"] == "check":
            frame = shared.read(Path(context))

            def parser(items, exit_code):
                return check_inventory(items, exit_code, row, frame)

        data = rank.cbmc(Path(source), row, None, int(code), complete == "True", deadline, inventory_parser=parser)
        if (row["kind"] == "check" and data["verdict"] == "SUCCESS"
                and not data["inventory"]["bound_frame_successes"]):
            data.update(verdict="UNKNOWN", inventory_status="MISSING_CHECK_FRAME")
    else:
        raise ValueError(f"unknown composite evidence action: {action}")
    run.dump(Path(output), data)


if __name__ == "__main__":
    main()
