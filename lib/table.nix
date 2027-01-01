/*
  One table tree, two renderings: `expandTable` turns a Table tree into
  imperative commands, and `toTextBlock` / `toTextBlockPretty` render it in
  block form. Preparation keeps validated rules with their chains; only
  command expansion flattens them. The prepared shape is private to this
  module, so block rendering never has to recover ownership from commands or
  pass rules through the text renderer's formatting context.
*/
{
  compatibility,
  lib,
  objects,
  text,
}:

let
  requireBody = import ./dsl/internal/require-body.nix { inherit lib; };
  location = import ./dsl/internal/location.nix { inherit lib; };
  ruleBody = import ./dsl/internal/rule-body.nix { inherit lib; };
  declaredBody = import ./dsl/structure/declared-body.nix { inherit compatibility lib objects; };
  tableTreeMarker = import ./table-tree-marker.nix { };
  fail = import ./fail.nix { };
  inherit (import ./describe.nix { inherit lib; }) describe;
  objectKindRegistry = import ./dsl/structure/object-kinds.nix { inherit lib objects; };
  # By Table-tree key, each kind's name in `declaredBody` and its JSON tag.
  objectKinds = lib.mapAttrs' (
    kind: cfg:
    lib.nameValuePair cfg.plural {
      inherit kind;
      inherit (cfg) tag;
    }
  ) objectKindRegistry;

  # Attribute names are sorted.
  sortedNames = builtins.attrNames;

  # Stateful objects come first: a set or map element can name one (a map
  # of quotas, say), and JSON and imperative text load commands in order.
  # The other kinds keep their sorted order.
  statefulObjectKindNames = [
    "counters"
    "quotas"
    "limits"
    "ctHelpers"
    "ctTimeouts"
    "ctExpectations"
    "secmarks"
    "synproxies"
    "ctCounts"
  ];
  orderedObjectKindNames =
    statefulObjectKindNames ++ lib.subtractLists statefulObjectKindNames (sortedNames objectKinds);

  # Each Table-tree key holding named entries, by its singular name.
  treeKeysBySingular = lib.mapAttrs (_: cfg: cfg.plural) objectKindRegistry // {
    chain = "chains";
  };

  /*
    Give a body its Scope, then declare it as `add.<kind>` does
    (./dsl/structure/declared-body.nix). The tree owns scope. It checks for a
    conflict first, as a chain's Symbolic priority resolves for the body's
    own `family`: a wrong family must not read as a wrong priority. A scope
    field that isn't a string is no conflict, and is left to `declaredBody`.
    Matching explicit fields remain useful when composing bodies. Raw
    commands can choose any scope.
  */
  prepareBody =
    kind: at: scope: userBody:
    let
      body = requireBody at userBody;
      conflicts = builtins.filter (
        key: builtins.isString (body.${key} or null) && body.${key} != scope.${key}
      ) (sortedNames scope);
      key = builtins.head conflicts;
    in
    if conflicts == [ ] then
      declaredBody.${kind} at (scope // body)
    else
      location.fail (location.within at [ key ])
        "must match its table-tree scope ${builtins.toJSON scope.${key}}, got ${builtins.toJSON body.${key}}";

  # Preparation lists the names in `chains` or in one kind's named objects,
  # and the indexes in a chain's `rules`, before it checks any entry, so a
  # wrongly shaped value fails here, at its path `at`, instead of as a bare
  # Nix type error.
  requireShape =
    isShape: expected: at: value:
    if isShape value then
      value
    else
      location.fail at "expected ${expected}, got a ${builtins.typeOf value}";

  requireNamedBodies = noun: requireShape builtins.isAttrs "an attribute set of ${noun} bodies";

  allowedBodyKeys = [
    "flags"
    "comment"
    "chains"
  ]
  ++ sortedNames objectKinds;

  # Reject unknown keys on a Table tree body. `handle` goes on with the
  # table's options for `declaredBody` to reject; a singular kind name
  # points to its plural.
  checkTableBody =
    tree: body:
    let
      unknownBodyKeys = lib.subtractLists (allowedBodyKeys ++ [ "handle" ]) (sortedNames body);
      misspelledPlurals = builtins.filter (key: treeKeysBySingular ? ${key}) unknownBodyKeys;
    in
    if unknownBodyKeys == [ ] then
      body
    else
      location.fail tree (
        "unsupported key(s): ${lib.concatStringsSep ", " unknownBodyKeys}; a Table tree takes ${lib.concatStringsSep ", " allowedBodyKeys}"
        +
          lib.optionalString (misspelledPlurals != [ ])
            "; write ${
              lib.concatMapStringsSep " and " (
                key: "`${treeKeysBySingular.${key}}` for `${key}`"
              ) misspelledPlurals
            }"
        + lib.optionalString (builtins.elem "elements" unknownBodyKeys) "; give a set or map its elements in its body, as `sets.<name>.elements` or `maps.<name>.elements`, or add them to a set defined elsewhere with `add.element`"
      );

  mergeTableTrees = import ./dsl/structure/merge-table-trees.nix {
    inherit
      checkTableBody
      lib
      objectKinds
      requireNamedBodies
      requireShape
      ;
  };

  # `tree` is the table tree's location (./dsl/internal/location.nix). An
  # object's key is the name it declares.
  prepareObject =
    tree: scope: pluralKey: name: userBody:
    let
      cfg = objectKinds.${pluralKey};
      at = location.within tree [
        pluralKey
        name
      ];
    in
    {
      kind = cfg.tag;
      body = prepareBody cfg.kind at (scope // { inherit name; }) userBody;
    };

  # A rule entry is a list of statements or a rule body with them in
  # `statements` (./dsl/internal/rule-body.nix).
  prepareRule =
    tree: scope: index: entry:
    let
      at = location.within tree [
        "chains"
        scope.chain
        "rules"
        (toString index)
      ];
    in
    prepareBody "rule" at scope (ruleBody.ruleEntry at entry);

  prepareChain =
    tree: scope: name: userBody:
    let
      at = location.within tree [
        "chains"
        name
      ];
      checkedBody = requireBody at userBody;
      rules = requireShape builtins.isList "a list of rules" (location.within at [ "rules" ]) (
        checkedBody.rules or [ ]
      );
    in
    {
      body = prepareBody "chain" at (scope // { inherit name; }) (removeAttrs checkedBody [ "rules" ]);
      rules = lib.imap0 (prepareRule tree (scope // { chain = name; })) rules;
    };

  prepareTable =
    value:
    let
      inherit (value) family name;
      tree = location.tableTree family name;
      body = removeAttrs value [
        "_type"
        "family"
        "name"
      ];
      checkedBody = checkTableBody tree body;
      tableOptions = builtins.intersectAttrs {
        flags = null;
        comment = null;
        handle = null;
      } checkedBody;
      scope = {
        inherit family;
        table = name;
      };
      chains = requireNamedBodies "chain" (location.within tree [ "chains" ]) (checkedBody.chains or { });
      presentKinds = builtins.filter (kind: checkedBody ? ${kind}) orderedObjectKindNames;
      objectsOfKind =
        kind:
        requireNamedBodies objectKinds.${kind}.tag (location.within tree [ kind ]) checkedBody.${kind};
    in
    {
      body = prepareBody "table" tree { inherit family name; } tableOptions;
      chains = map (name: prepareChain tree scope name chains.${name}) (sortedNames chains);
      objects = lib.concatMap (
        kind:
        let
          bodiesByName = objectsOfKind kind;
        in
        map (name: prepareObject tree scope kind name bodiesByName.${name}) (sortedNames bodiesByName)
      ) presentKinds;
    };

  # Declare all chains before objects (verdict maps can reference chains),
  # then objects before rules (rules can reference both). Rules keep source
  # order within each chain. Dependencies inside raw bodies are caller-owned.
  expandTable =
    tree:
    let
      table = prepareTable tree;
      add = kind: body: { add.${kind} = body; };
    in
    [ (add "table" table.body) ]
    ++ map (chain: add "chain" chain.body) table.chains
    ++ map (object: add object.kind object.body) table.objects
    ++ lib.concatMap (chain: map (add "rule") chain.rules) table.chains;

  # Key a Table tree by `(family, name)` for grouping. A tree whose family
  # or name isn't a string stays ungrouped and fails in `prepareTable`.
  tableKey =
    tree:
    if builtins.isString tree.family && builtins.isString tree.name then
      builtins.toJSON [
        tree.family
        tree.name
      ]
    else
      null;

  # Group a run of consecutive Table trees by `(family, name)`, keeping the
  # position of the first tree of each table.
  groupRun =
    entries:
    let
      step =
        acc: entry:
        let
          key = tableKey entry.tree;
        in
        if key == null then
          acc // { order = acc.order ++ [ { entries = [ entry ]; } ]; }
        else if acc.byKey ? ${key} then
          acc
          // {
            byKey = acc.byKey // {
              ${key} = acc.byKey.${key} ++ [ entry ];
            };
          }
        else
          {
            order = acc.order ++ [ { inherit key; } ];
            byKey = acc.byKey // {
              ${key} = [ entry ];
            };
          };
      grouped = lib.foldl' step {
        order = [ ];
        byKey = { };
      } entries;
    in
    map (slot: if slot ? key then grouped.byKey.${slot.key} else slot.entries) grouped.order;

  expandGroup =
    entries:
    if builtins.length entries == 1 then
      expandTable (builtins.head entries).tree
    else
      expandTable (mergeTableTrees entries);

  /*
    Expand a run of consecutive Table trees (`[ { path; tree; } ]`) from
    `dsl.ruleset`. Trees of the same `(family, name)` merge before
    Expansion and expand once at the first tree's position; a table with a
    single tree expands through `expandTable` unchanged.
  */
  expandTables =
    entries:
    if builtins.length entries == 1 then
      expandTable (builtins.head entries).tree
    else
      lib.concatMap expandGroup (groupRun entries);

  /*
    Render one Table tree's contents in block form. `api` names the
    renderer in errors, `pretty` selects multi-line output, and `tree` is
    the Table tree. Returns the table's `flags` and `comment`, then the
    chain and object declarations, each ending with a newline, without the
    `table <family> <name> { … }` wrapper. Throws when `tree` is not a
    Table tree, saying what it got; text refuses what block grammar cannot
    spell.
  */
  renderTableBlock =
    api: pretty:
    let
      # Bound before `tree`, so each renderer builds its text modules once.
      render = text.renderTableBlock api pretty;
    in
    tree:
    if !(tableTreeMarker.isTableTree tree) then
      fail api "expected one Table tree from `dsl.table`, got ${describe tree}; render a ruleset with `toText`"
    else
      let
        table = prepareTable tree;
      in
      # Validate even an empty table's omitted wrapper fields. Construction
      # stays lazy; validation is forced when the rendered string is needed.
      builtins.deepSeq table.body (render table);
in
{
  inherit expandTable expandTables;

  /*
    Render a Table tree for a host module that supplies the
    `table <family> <name> { … }` wrapper itself, such as nixpkgs'
    `networking.nftables.tables.<name>.content`. Takes the Table tree and
    returns compact block-form text; see `renderTableBlock` for failures.
  */
  toTextBlock = renderTableBlock "toTextBlock" false;

  /*
    Multi-line variant of `toTextBlock`, for readable generated
    configuration. Takes the Table tree and returns block-form text with
    each statement on its own indented line; see `renderTableBlock` for
    failures.
  */
  toTextBlockPretty = renderTableBlock "toTextBlockPretty" true;
}
