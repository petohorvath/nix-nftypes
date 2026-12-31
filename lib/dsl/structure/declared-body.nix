/*
  The body of each object kind that `add` and `create` declare, checked and
  put in its JSON spelling under every rule ADR 0009 sets for a declaring
  body. The command builders (./commands.nix) and Table trees
  (../../table.nix) both declare through it, so a rule added here reaches
  both.

  Returns `{ <kind> = location: body: <JSON body>; … }`, with the DSL's
  singular kind names. `location` is where the body is
  (../internal/location.nix) and `body` the body in its DSL spelling, with
  its own `family`, `table`, and `name`. The result holds only the fields
  given, without null ones. `element` is among the kinds, though its `name`
  selects a set: `add.element` follows the same rules but for that name.

  A body that breaks several rules throws for the first of these:

  1. a `name` with a leading `@`, on a kind a Reference can name;
  2. a `handle`;
  3. a JSON spelling, or a rule without a list of statements;
  4. a Symbolic priority that a chain's family and hook don't resolve;
  5. the kind's schema body.
*/
{
  compatibility,
  lib,
  objects,
}:

let
  chainPriority = import ../internal/chain-priority.nix { inherit compatibility lib; };
  compact = import ../internal/compact.nix { inherit lib; };
  namedObjectKinds = import ./object-kinds.nix { inherit lib objects; };
  rejectHandle = import ../internal/reject-handle.nix { inherit lib; };
  rename = import ../internal/rename.nix { inherit lib; };
  ruleBody = import ../internal/rule-body.nix { inherit lib; };
  validate = import ../internal/validate.nix { inherit lib; };
  inherit (import ../internal/location.nix { inherit lib; }) fail within;
  inherit (import ../internal/reference.nix { inherit lib; }) normaliseBareName;

  # The `name` declares the object, so it is the bare name: `"@s"` would
  # declare a set no Reference could name without ambiguity.
  rejectAtName =
    location: body:
    let
      name = body.name or null;
    in
    if builtins.isString name && lib.hasPrefix "@" name then
      fail (within location [
        "name"
      ]) "a declared object takes its bare name; drop the leading `@`, which only a Reference adds"
    else
      body;

  # `toJsonBody location body` is the kind's own step, from the DSL spelling
  # to the JSON one. A body that isn't an attrset reaches `validate`, which
  # rejects it.
  prepare =
    { type, toJsonBody }:
    location: body:
    let
      jsonBody = toJsonBody location (rejectHandle location body);
    in
    validate {
      inherit location type;
      value = if builtins.isAttrs jsonBody then compact jsonBody else jsonBody;
    };

  prepareNamedObject =
    cfg:
    let
      prepareBody = prepare {
        type = cfg.body;
        toJsonBody = cfg.renameBody;
      };
    in
    location: body: prepareBody location (rejectAtName location body);
in
lib.mapAttrs (_: prepareNamedObject) namedObjectKinds
// {
  table = prepare {
    type = objects.tableBody;
    toJsonBody = rename.none;
  };
  chain = prepare {
    type = objects.chainBody;
    toJsonBody = location: body: chainPriority location (body.family or null) body;
  };
  # nft 1.1.6's JSON parser ignores a handle on `add rule`, so the body has
  # none.
  rule = prepare {
    type = objects.addRuleBody;
    toJsonBody = ruleBody.ruleBody;
  };
  # Adds elements to a set or map, which may be defined elsewhere, so its
  # `name` takes the bare name with or without the `@`.
  element = prepare {
    type = objects.elementBody;
    toJsonBody =
      location: body:
      let
        renamed = rename.element location body;
      in
      if builtins.isAttrs renamed then normaliseBareName location renamed else renamed;
  };
}
