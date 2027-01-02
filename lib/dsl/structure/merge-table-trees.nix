/*
  Merge Table trees of the same table before Expansion, so modules that
  each contribute a `dsl.table` for one `(family, name)` compose into a
  single table declaration.

  - Chains and each named-object collection union by name; bodies of the
    same name merge field by field, and the merged tree is validated as a
    whole so partial base-chain fields split across trees are allowed.
  - A null field counts as unset, as `declaredBody` drops null fields.
  - A chain's `rules` concatenate in list order.
  - Set and map `elements`, and a chain's or flowtable's `dev`, union
    without duplicates in first-seen order; equal values stay as written.
  - One element with a different `timeout` or `expires` in two trees throws
    like any other conflict, as nft would keep one of them silently.
  - Every other field set to different values throws at the field's path,
    naming both values and both trees by their position in `dsl.ruleset`.
    `flags` compares regardless of order, repeats, and of string vs
    one-item list; `prio` compares as written. A `handle` never conflicts:
    the first goes on for `declaredBody` to reject.

  Malformed trees, collections, bodies, and `rules` fail through the
  same located errors as single-tree preparation.
*/
{
  checkTableBody,
  lib,
  objectKinds,
  requireNamedBodies,
  requireShape,
  tableOptionKeys,
}:

let
  inherit (import ../../describe.nix { inherit lib; }) describe;
  inherit (import ../../module-property.nix { inherit lib; }) isModuleProperty modulePropertyMessage;
  location = import ../internal/location.nix { inherit lib; };
  requireBody = import ../internal/require-body.nix { inherit lib; };
  tableTreeMarker = import ../../table-tree-marker.nix { };

  # Fields whose values union without duplicates in first-seen order, by
  # named-object plural key. Chains union `dev` as well.
  unionFieldsByKind = {
    flowtables = [ "dev" ];
    maps = [ "elements" ];
    sets = [ "elements" ];
  };

  # Where an element's key is, by the plural key of the kinds with
  # `elements`: a map's element is a `[ key value ]` pair.
  elementKeysByKind = {
    maps =
      element: if builtins.isList element && element != [ ] then builtins.head element else element;
    sets = element: element;
  };

  asList = value: if builtins.isList value then value else [ value ];

  isStringOrStringList =
    value: builtins.isString value || (builtins.isList value && builtins.all builtins.isString value);

  normaliseFlags = value: lib.sort builtins.lessThan (lib.unique (asList value));

  flagsEqual =
    a: b:
    if isStringOrStringList a && isStringOrStringList b then
      normaliseFlags a == normaliseFlags b
    else
      a == b;

  # Whether `value` is plain data, which `builtins.toJSON` renders without
  # failing or copying a path to the store.
  isJsonValue =
    value:
    value == null
    || builtins.isBool value
    || builtins.isInt value
    || builtins.isFloat value
    || builtins.isString value
    || (builtins.isList value && builtins.all isJsonValue value)
    || (
      builtins.isAttrs value
      && !(value ? _type)
      && !(value ? __functor)
      && !(lib.isDerivation value)
      && builtins.all isJsonValue (builtins.attrValues value)
    );

  # `value`, for which `isJsonValue` holds, as an attribute name.
  jsonKey = value: builtins.unsafeDiscardStringContext (builtins.toJSON value);

  # `lib.unique`, which compares every pair, in `O(n log n)` for JSON
  # values: two sets of thousands of elements are common, as in blocklists.
  uniqueValues =
    values:
    let
      keys = map jsonKey values;
      # The first of several equal names wins in `listToAttrs`.
      firstIndex = builtins.listToAttrs (lib.imap0 (index: key: lib.nameValuePair key index) keys);
      isFirst = index: firstIndex.${builtins.elemAt keys index} == index;
    in
    if builtins.all isJsonValue values then
      lib.concatLists (lib.imap0 (index: value: lib.optional (isFirst index) value) values)
    else
      lib.unique values;

  # Union two `elements` or `dev` values without duplicates, keeping
  # first-seen order and leaving equal values as written.
  mergeUnion = a: b: if a == b then a else uniqueValues (asList a ++ asList b);

  /*
    Two elements of different trees in `sources`, each `{ path; value; }`,
    that have one key but a different `timeout` or `expires`, as `{ first;
    second; }` of `{ path; value; }`, or null. nft loads one of the two
    lifetimes without an error, and which one depends on the set and the
    order. Keys compare as written, and an element that is not plain data
    is left for validation.
  */
  findLifetimeConflict =
    elementKey: sources:
    let
      readElement =
        path: element:
        let
          keyExpression = elementKey element;
          isWrapped =
            builtins.isAttrs keyExpression
            && builtins.isAttrs (keyExpression.elem or null)
            && keyExpression.elem ? val;
          fields = if isWrapped then keyExpression.elem else { };
        in
        {
          inherit path;
          value = element;
          key = jsonKey (if isWrapped then fields.val else keyExpression);
          lifetime = {
            timeout = fields.timeout or null;
            expires = fields.expires or null;
          };
        };
      elements = lib.concatMap (
        source: map (readElement source.path) (builtins.filter isJsonValue (asList source.value))
      ) sources;
      conflictIn =
        group:
        let
          conflictsWith = a: b: a.path != b.path && a.lifetime != b.lifetime;
          first = lib.findFirst (a: builtins.any (conflictsWith a) group) null group;
        in
        # Most groups hold one lifetime, which spares comparing every pair.
        if
          builtins.all (element: element.lifetime == (builtins.head group).lifetime) group || first == null
        then
          null
        else
          {
            inherit first;
            second = lib.findFirst (conflictsWith first) null group;
          };
      conflicts = builtins.filter (conflict: conflict != null) (
        map conflictIn (builtins.attrValues (builtins.groupBy (element: element.key) elements))
      );
    in
    if conflicts == [ ] then null else builtins.head conflicts;

  renderValue = value: if isJsonValue value then builtins.toJSON value else describe value;

  # Throw at `loc` for `a` and `b`, each `{ path; value; }`, naming both.
  failConflict =
    loc: a: b:
    location.fail loc "conflicting values ${renderValue a.value} in dsl.ruleset child ${a.path} and ${renderValue b.value} in child ${b.path}";

  requireCollection =
    noun: loc: value:
    if isModuleProperty value then
      location.fail loc (modulePropertyMessage {
        inherit value;
      })
    else
      requireNamedBodies noun loc value;

  requireRules =
    loc: value:
    if isModuleProperty value then
      location.fail loc (modulePropertyMessage {
        inherit value;
      })
    else
      requireShape builtins.isList "a list of rules" loc value;

  /*
    Merge the fields of one body (table options, chain without `rules`,
    or a named object) across `sources`, each `{ path; body; }`, at `loc`.
    Tracks the child path that first set each field so a conflict names
    the two trees that actually disagreed.
  */
  mergeFieldMap =
    {
      loc,
      unionFields,
    }:
    sources:
    let
      mergeOneField =
        field: fieldSources:
        let
          fieldLoc = location.within loc [ field ];
          isUnion = builtins.elem field unionFields;
          isSame =
            if field == "handle" then
              _: _: true
            else if field == "flags" then
              flagsEqual
            else
              a: b: a == b;
          step =
            acc: src:
            if src.value == null then
              acc
            else if acc == null then
              src
            else if isModuleProperty acc.value then
              location.fail fieldLoc (modulePropertyMessage {
                inherit (acc) value;
              })
            else if isModuleProperty src.value then
              location.fail fieldLoc (modulePropertyMessage {
                inherit (src) value;
              })
            else if isUnion then
              {
                inherit (acc) path;
                value = mergeUnion acc.value src.value;
              }
            else if isSame acc.value src.value then
              acc
            else
              failConflict fieldLoc acc src;
        in
        lib.foldl' step null fieldSources;

      allFields = lib.unique (lib.concatMap (src: builtins.attrNames src.body) sources);
    in
    lib.foldl' (
      acc: field:
      let
        fieldSources = lib.concatMap (
          src:
          lib.optional (src.body ? ${field}) {
            inherit (src) path;
            value = src.body.${field};
          }
        ) sources;
        result = mergeOneField field fieldSources;
      in
      if result == null then acc else acc // { ${field} = result.value; }
    ) { } allFields;

  mergeChains =
    treeLoc: checkedEntries:
    let
      chainsLoc = location.within treeLoc [ "chains" ];
      entriesWithChains = lib.concatMap (
        entry:
        lib.optional (entry.body ? chains) {
          inherit (entry) path;
          chains = requireCollection "chain" chainsLoc entry.body.chains;
        }
      ) checkedEntries;
      chainNames = lib.unique (lib.concatMap (entry: builtins.attrNames entry.chains) entriesWithChains);
      mergeOneChain =
        chainName:
        let
          chainLoc = location.within chainsLoc [ chainName ];
          sources = lib.concatMap (
            entry:
            lib.optional (entry.chains ? ${chainName}) {
              inherit (entry) path;
              body = requireBody chainLoc entry.chains.${chainName};
            }
          ) entriesWithChains;
          rulesLoc = location.within chainLoc [ "rules" ];
          hasRules = builtins.any (src: src.body ? rules) sources;
          mergedRules = lib.concatMap (
            src: lib.optionals (src.body ? rules) (requireRules rulesLoc src.body.rules)
          ) sources;
          mergedFields = mergeFieldMap {
            loc = chainLoc;
            unionFields = [ "dev" ];
          } (map (src: src // { body = removeAttrs src.body [ "rules" ]; }) sources);
        in
        mergedFields // lib.optionalAttrs hasRules { rules = mergedRules; };
    in
    if entriesWithChains == [ ] then
      null
    else
      builtins.listToAttrs (map (name: lib.nameValuePair name (mergeOneChain name)) chainNames);

  mergeObjectKind =
    treeLoc: pluralKey: checkedEntries:
    let
      kindLoc = location.within treeLoc [ pluralKey ];
      inherit (objectKinds.${pluralKey}) tag;
      entriesWithKind = lib.concatMap (
        entry:
        lib.optional (entry.body ? ${pluralKey}) {
          inherit (entry) path;
          objects = requireCollection tag kindLoc entry.body.${pluralKey};
        }
      ) checkedEntries;
      objectNames = lib.unique (lib.concatMap (entry: builtins.attrNames entry.objects) entriesWithKind);
      unionFields = unionFieldsByKind.${pluralKey} or [ ];
      mergeOneObject =
        objectName:
        let
          objectLoc = location.within kindLoc [ objectName ];
          sources = lib.concatMap (
            entry:
            lib.optional (entry.objects ? ${objectName}) {
              inherit (entry) path;
              body = requireBody objectLoc entry.objects.${objectName};
            }
          ) entriesWithKind;
          merged = mergeFieldMap {
            loc = objectLoc;
            inherit unionFields;
          } sources;
          lifetimeConflict = findLifetimeConflict elementKeysByKind.${pluralKey} (
            lib.concatMap (
              src:
              lib.optional ((src.body.elements or null) != null) {
                inherit (src) path;
                value = src.body.elements;
              }
            ) sources
          );
        in
        # Forcing `merged` first reports a conflict on another field, or a
        # module property in place of the elements, before the lifetimes.
        if merged ? elements && elementKeysByKind ? ${pluralKey} && lifetimeConflict != null then
          failConflict (location.within objectLoc [
            "elements"
          ]) lifetimeConflict.first lifetimeConflict.second
        else
          merged;
    in
    builtins.listToAttrs (map (name: lib.nameValuePair name (mergeOneObject name)) objectNames);
in
# `entries` is a list of `{ path; tree; }` for the same `(family, name)`.
entries:
let
  first = (builtins.head entries).tree;
  inherit (first) family name;
  treeLoc = location.tableTree family name;

  checkedEntries = map (
    entry:
    let
      rawBody = removeAttrs entry.tree [
        "_type"
        "family"
        "name"
      ];
    in
    {
      inherit (entry) path;
      body = checkTableBody treeLoc rawBody;
    }
  ) entries;

  mergedTableOptions =
    mergeFieldMap
      {
        loc = treeLoc;
        unionFields = [ ];
      }
      (
        map (entry: {
          inherit (entry) path;
          body = builtins.intersectAttrs tableOptionKeys entry.body;
        }) checkedEntries
      );

  mergedChains = mergeChains treeLoc checkedEntries;

  presentKinds = builtins.filter (kind: builtins.any (entry: entry.body ? ${kind}) checkedEntries) (
    builtins.attrNames objectKinds
  );

  mergedObjects = builtins.listToAttrs (
    map (kind: lib.nameValuePair kind (mergeObjectKind treeLoc kind checkedEntries)) presentKinds
  );
in
{
  _type = tableTreeMarker.type;
  inherit family name;
}
// mergedTableOptions
// lib.optionalAttrs (mergedChains != null) { chains = mergedChains; }
// mergedObjects
