/*
  Ruleset envelope. For command builders (add, create, delete, destroy,
  flush, list, rename, reset, replace, insert) see ./commands.nix. A raw
  command passes through unvalidated, so users can always drop to raw JSON
  if needed; only its shape is checked (../../ruleset-entry.nix).
*/
{
  expandTables,
  lib,
  resetOrder,
  rulesetEntry,
}:

let
  inherit (import ../../ruleset-shape.nix { }) isRuleset;
  inherit (import ../../table-tree-marker.nix { }) isTableTree;

  inherit (import ../../describe.nix { inherit lib; }) describe;
  fail = import ../../fail.nix { } "dsl.ruleset";
  inherit (import ../../module-property.nix { inherit lib; })
    findModuleProperty
    modulePropertyMessage
    ;

  # Table preparation belongs to the table module. The ruleset only knows
  # how to combine tables, rulesets, nested lists, and the raw-command
  # escape hatch. A ruleset's commands are spliced in place, since nft
  # rejects a ruleset nested inside another.
  # `path` locates `child` among the children, for an error.
  flattenChild =
    path: child:
    let
      moduleProperty = findModuleProperty child;
      entryProblem = rulesetEntry.entryProblem child;
      at = lib.concatStringsSep "." path;
    in
    if isTableTree child then
      [
        {
          isTree = true;
          path = at;
          value = child;
        }
      ]
    else if isRuleset child then
      flattenChildren (path ++ [ "nftables" ]) child.nftables
    else if builtins.isList child then
      flattenChildren path child
    else if builtins.isFunction child || child ? __functor then
      fail "invalid child: expected a Table tree, ruleset, command attrset, or list, got a function, such as a builder not yet called; call it, as in `flush.ruleset { }`"
    # A command's values are bodies, so one holding a function is a
    # namespace of builders, such as `dsl.flush`.
    else if builtins.isAttrs child && lib.any builtins.isFunction (builtins.attrValues child) then
      fail "invalid child: expected a Table tree, ruleset, command attrset, or list, got a namespace of builders with ${lib.concatStringsSep ", " (builtins.attrNames child)}; call one of them, as in `flush.ruleset { }`"
    else if moduleProperty != null then
      fail "${
        lib.concatStringsSep "." (path ++ moduleProperty.path)
      }: ${modulePropertyMessage moduleProperty}"
    else if builtins.isAttrs child && entryProblem != null then
      fail "${at}: ${entryProblem}"
    else if builtins.isAttrs child then
      [
        {
          isTree = false;
          value = child;
        }
      ]
    else
      fail "invalid child: expected a Table tree, ruleset, command attrset, or list, got ${describe child}";

  flattenChildren =
    path: children:
    lib.concatLists (lib.imap0 (index: flattenChild (path ++ [ (toString index) ])) children);

  # Expand each run of Table trees between two commands at once, so the
  # table module can merge trees of the same table without crossing a
  # command. The run is expanded at its first tree.
  expandItems =
    items:
    let
      isTreeAt =
        index: index >= 0 && index < builtins.length items && (builtins.elemAt items index).isTree;
      # The run's items from `start` on. `genericClosure` keeps a long run
      # from nesting calls.
      runFrom =
        start:
        map ({ key }: builtins.elemAt items key) (
          builtins.genericClosure {
            startSet = [ { key = start; } ];
            operator = { key }: lib.optional (isTreeAt (key + 1)) { key = key + 1; };
          }
        );
    in
    lib.concatLists (
      lib.imap0 (
        index: item:
        if !item.isTree then
          [ item.value ]
        else if isTreeAt (index - 1) then
          [ ]
        else
          expandTables (
            map (entry: {
              inherit (entry) path;
              tree = entry.value;
            }) (runFrom index)
          )
      ) items
    );
in
{
  /*
    Assemble the top-level ruleset envelope. `children` is a list of Table
    trees (merged per table within each run between commands and expanded),
    rulesets (their commands spliced in place), bare command attrsets
    (passed through unvalidated), or nested lists of these. Returns
    `{ nftables = [ commands ]; }` and throws for a non-list `children` or
    any other child.

    It also throws when a reset of a counter, quota, set, map, or rule,
    built or raw, is not the last command. The same holds for a raw
    `reset.counters`, `reset.quotas`, or `reset.rules`. nft runs such a
    reset only there; anywhere else it resets nothing yet still exits 0.
  */
  ruleset =
    children:
    let
      commands =
        if builtins.isList children then
          expandItems (flattenChildren [ ] children)
        else
          fail "expected a list of children, got ${describe children}; wrap it in a list: dsl.ruleset [ … ]";
    in
    {
      nftables =
        if resetOrder.isRunAsWritten commands then
          commands
        else
          fail "a reset of a ${resetOrder.kindsText}, or a raw ${resetOrder.pluralFormsText}, must be the last command; nft resets nothing for one placed earlier";
    };
}
