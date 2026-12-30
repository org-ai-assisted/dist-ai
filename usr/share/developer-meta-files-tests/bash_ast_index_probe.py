#!/usr/bin/python3 -Bsu

## Copyright (C) 2026 - 2026 ENCRYPTED SUPPORT LLC <adrelanos@whonix.org>
## See the file COPYING for copying conditions.

## AI-Assisted

## Direct unit probe of the dist_ai.bash_ast tree index. The style rules query one
## parsed tree dozens of times; a full walk per query makes checking a large script
## take many seconds. Pins BOTH halves: repeated queries walk a parsed tree ONCE, and
## an indexed query returns exactly what a direct walk returns, in the same order.
## Drives the REAL shipped module (no copy). Used by test_bash_ast_index.sh.

import copy
import os
import sys
from unittest import mock

_LIB = os.path.join(
    os.path.dirname(os.path.dirname(os.path.dirname(
        os.path.realpath(__file__)))),
    "lib", "python3", "dist-packages")
if os.path.isdir(_LIB) and _LIB not in sys.path:
    sys.path.insert(0, _LIB)

from dist_ai import bash_ast  # noqa: E402

_failures = 0


def _check(name, ok):
    global _failures
    if ok:
        print("PASS: %s" % name)
    else:
        print("FAIL: %s" % name)
        _failures += 1


SOURCE = """\
f() {
  if true; then echo "$(date | tr a b)" > /dev/null; fi
}
for x in a b; do case "$x" in a) f "$x" ;; *) : ;; esac; done
f one || f two && declare y=1
"""
TYPES = ("CallExpr", "BinaryCmd", "FuncDecl", "CaseClause", "DeclClause", "NoSuchType")

tree = bash_ast.parse(SOURCE)

## A deep copy is not a parsed root, so its queries always walk directly.
unindexed = copy.deepcopy(tree)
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


## The regression: count how often the root's values are read, i.e. full walks. A dict
## SUBCLASS as the root keeps this independent of the module's internals.
class CountingRoot(dict):
    reads = 0

    def values(self):
        CountingRoot.reads += 1
        return super().values()


real_loads = bash_ast.json.loads
with mock.patch.object(bash_ast.json, "loads", lambda text: CountingRoot(real_loads(text))):
    counted = bash_ast.parse(SOURCE)
for _ in range(10):
    for type_name in TYPES:
        list(bash_ast.nodes_of_type(counted, type_name))
    list(bash_ast.iter_nodes(counted))
_check("70 whole-tree queries walk the tree once (walked %d times)" % CountingRoot.reads,
       CountingRoot.reads == 1)

if _failures:
    print("")
    print("FAILED (%d)" % _failures)
    sys.exit(1)
print("")
print("OK")
