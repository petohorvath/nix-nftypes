/*
  Public entry point for the `dsl` layer — a declarative DSL emphasizing:
    - Path-based field access (`fields.tcp.dport`), one Field leaf per
      key nft loads as written
    - Top-level operator functions (`eq`, `ne`, `inSet`, `notInSet`, …)
    - Variant namespaces via `__functor` (`counter {…}` vs `counter.auto`)
    - Table trees (`chains.<name>.rules = [...]`) in place of
      context-threading builders
    - One camelCase spelling for each JSON key (handled by
      internal/rename.nix)
*/
{
  comparesHour,
  compatibility,
  deleteBodiesByTag,
  enums,
  lib,
  objects,
  selectBodiesByTag,
  expandTables,
  isMatchKey,
  isRangeOrPrefix,
  isSet,
  resetOrder,
  rulesetEntry,
  statementBodiesByTag,
  expressionBodiesByTag,
  expressionBodies,
}:

let
  validate = import ./internal/validate.nix { inherit lib; };
  rename = import ./internal/rename.nix { inherit lib; };
  # Statement and expression builders validate each value against its
  # tag's body.
  statement = import ./internal/builder.nix {
    inherit lib;
    bodiesByTag = statementBodiesByTag;
    renames = rename.statement;
  };
  expression = import ./internal/builder.nix {
    inherit lib;
    bodiesByTag = expressionBodiesByTag;
    namespace = [ "expr" ];
  };

  fields = import ./fields { inherit enums lib; };
  ops = import ./ops.nix {
    inherit
      comparesHour
      isMatchKey
      isRangeOrPrefix
      isSet
      lib
      statement
      ;
  };
  verdicts = import ./verdicts.nix { inherit statement; };
  exprs = import ./exprs.nix {
    inherit
      expression
      expressionBodies
      fields
      lib
      ;
  };
  payload = import ./payload.nix { inherit expression expressionBodies; };
  actions = import ./actions { inherit lib statement; };
  ruleset = import ./structure/ruleset.nix {
    inherit
      expandTables
      lib
      resetOrder
      rulesetEntry
      ;
  };
  table = import ./structure/table.nix { inherit lib; };
  commands = import ./structure/commands.nix {
    inherit
      compatibility
      deleteBodiesByTag
      lib
      objects
      selectBodiesByTag
      validate
      ;
  };
  mergeDisjoint = import ./internal/merge-disjoint.nix { inherit lib; };
in
# One flat namespace plus a few nested ones. The layers must define
# disjoint names; the merge throws on any name two of them define.
mergeDisjoint {
  structure = {
    inherit fields table;
    inherit (ruleset) ruleset;
    # The payload escape hatches are expression constructors like the
    # rest of `expr`.
    expr = mergeDisjoint { inherit exprs payload; };
    inherit (commands)
      add
      create
      delete
      destroy
      flush
      insert
      list
      rename
      replace
      reset
      ;
  };
  inherit ops; # eq, ne, lt, gt, le, ge, inSet, notInSet, hasAnyFlag
  inherit verdicts; # accept, drop, continue, return, jump, goto
  inherit actions; # counter, log, limit, snat, resetStmt, notrack, …
}
