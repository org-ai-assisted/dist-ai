#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Direct unit probe of the dist_ai.bash_ast tree index. The style rules query one
## parsed tree dozens of times; a full walk per query makes checking a large script
## take many seconds. Pins BOTH halves: repeated queries walk a parsed tree ONCE, and
## an indexed query returns exactly what a direct walk returns, in the same order.
## Drives the REAL shipped module (no copy). Used by test_bash_ast_index.sh.

import gc
import json
import os
import sys
import weakref
from unittest import mock

_LIB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.realpath(__file__)))),
    "lib", "python3", "dist-packages")
if os.path.isdir(_LIB) and _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from dist_ai import bash_ast, context, engine, gate  # noqa: E402
from probe_report import check as _check, finish  # noqa: E402

SOURCE = """\
f() {
  if true; then echo "$(date | tr a b)" > /dev/null; fi
}
for x in a b; do case "$x" in a) f "$x" ;; *) : ;; esac; done
f one || f two && declare y=1
"""
TYPES = ("CallExpr", "BinaryCmd", "FuncDecl", "CaseClause", "DeclClause", "NoSuchType")

tree = bash_ast.parse(SOURCE)

## A plain dict is not a parsed root, so its queries always walk directly.
unindexed = json.loads(json.dumps(tree))
_check("all nodes: same nodes in the same order",
       list(bash_ast.iter_nodes(tree)) == list(bash_ast.iter_nodes(unindexed)))
for type_name in TYPES:
    _check("%s: same nodes in the same order" % type_name,
           list(bash_ast.nodes_of_type(tree, type_name))
           == list(bash_ast.nodes_of_type(unindexed, type_name)))
_check("the source has commands to find", len(list(bash_ast.call_exprs(tree))) > 5)

## A subtree query is confined to the subtree.
body = next(bash_ast.nodes_of_type(tree, "FuncDecl"))
_check("a subtree query stays inside the subtree",
       0 < len(list(bash_ast.call_exprs(body))) < len(list(bash_ast.call_exprs(tree))))

## A second tree has its own index.
other = bash_ast.parse("echo only")
_check("a second parsed tree is queried on its own",
       len(list(bash_ast.call_exprs(other))) == 1
       and len(list(bash_ast.call_exprs(tree))) > 5)


## The regression: count how often the first statement's values are read, i.e. full walks.
## A dict SUBCLASS as that node keeps this independent of the module's internals.
class CountingNode(dict):
    reads = 0

    def values(self):
        CountingNode.reads += 1
        return super().values()


def loads_counting(text):
    parsed = json_loads(text)
    parsed["Stmts"][0] = CountingNode(parsed["Stmts"][0])
    return parsed


json_loads = json.loads
with mock.patch.object(bash_ast.json, "loads", loads_counting):
    counted = bash_ast.parse(SOURCE)
## A rule parses snippets of its own (a nested 'bash -c', an operator lookup) while the
## checked file's tree is still in use.
for number in range(10):
    bash_ast.parse("echo %d" % number)
    for type_name in TYPES:
        list(bash_ast.nodes_of_type(counted, type_name))
    list(bash_ast.iter_nodes(counted))
_check("70 whole-tree queries between other parses walk the tree once (walked %d times)"
       % CountingNode.reads, CountingNode.reads == 1)

## A finished tree is freed at once: checking many large files must not pile them up.
gc.disable()
freed = weakref.ref(counted["Stmts"][0])
del counted
_check("a tree that is no longer used is freed without a garbage collection",
       freed() is None)
gc.enable()

## The caller of a scan holds the contexts of all its files, so the engine must let go of
## each file's tree once that file is done.
for action in (engine.detect, engine.fix_source):
    held = context.FileContext("held.sh", "#!/bin/bash\n" + SOURCE)
    held._binary = held._vendored = False
    with mock.patch.object(bash_ast.json, "loads", loads_counting):
        kept = weakref.ref(held.tree["Stmts"][0])
    alive_before = kept() is not None
    action(held)
    gc.collect()
    _check("engine.%s keeps no tree in the file's context" % action.__name__,
           alive_before and kept() is None)
    _check("the tree is still available after engine.%s" % action.__name__,
           len(list(bash_ast.call_exprs(held.tree))) > 5)

    ## A rule that crashes fails its file only; the scan goes on.
    with mock.patch.object(context.FileContext, "is_shell",
                           mock.PropertyMock(side_effect=RuntimeError)):
        try:
            action(held)
            crashed = False
        except RuntimeError:
            crashed = True
    _check("engine.%s keeps no tree after a crash" % action.__name__,
           crashed and held._tree is None)

four = "#!/bin/bash\nif true; then\n    echo x\nfi\n"
added = [context.FileContext("four.sh", four),
         context.FileContext("waived.sh", four + "## style-ok: indent-unit\n")]
with mock.patch.object(gate, "_added_shell_names", lambda *_args: ["four.sh", "waived.sh"]), \
        mock.patch.object(gate.gitdiff, "blob_contexts", lambda *_args: added):
    found = list(gate.check_added_file_indent(["four.sh", "waived.sh"], "HEAD", True, "/", ""))
_check("the indent check of added files reports the unwaived file only",
       [finding.path for finding in found] == ["four.sh"])
_check("the indent check of added files keeps no trees",
       [ctx._tree for ctx in added] == [None, None])

sys.exit(finish())
