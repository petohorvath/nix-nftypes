/*
  Aggregator of pre-built expression field trees: the payload fields of
  ./payload.nix, and the leaves of each expression with a key. Users write
  e.g.:
    inherit (nftlib.dsl.fields) ct ip meta tcp;
    eq tcp.dport 22
    eq ip.saddr "10.0.0.1"

  A leaf is an expression nft loads as written in some rule, though it can
  need a table family or hook there. A key nft loads only with a
  refinement has no leaf, such as a FIB result, which needs `saddr` or
  `daddr` among its flags, or an IPsec key, which needs a direction; its
  `dsl.expr` constructor builds it. Each key has one name: a leaf, or a
  constructor that takes its refinement, and `dsl.expr.ct`, `rt`, and
  `osf` throw without one, pointing to the leaf.
*/
{ enums, lib }:

let
  inherit (import ../../schema/expression-keys.nix { inherit lib; }) leafKeysByTag;

  payloadFields = import ./payload.nix { inherit lib; };

  # The leaves of the expression `tag`, one for each of `keys`:
  #   fields.meta.mark == { meta = { key = "mark"; }; }
  keyLeaves =
    tag: keys:
    lib.genAttrs keys (key: {
      ${tag} = { inherit key; };
    });
in
payloadFields
// lib.mapAttrs keyLeaves {
  # The keys nft loads without a refinement, but the aliases, such as
  # `ibriport` for `ibrname`, which name a key that has a leaf.
  inherit (leafKeysByTag) ct meta osf;

  rt = enums.rtKey;
  socket = enums.socketKey;
  # Tunnel metadata, distinct from the `tunnel` Named object and from the
  # tunnel-inner-header payload form.
  tunnel = enums.tunnelKey;
}
