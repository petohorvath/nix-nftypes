/*
  "Still misbehaves": each case in ../fixtures/nft-misbehaviour.nix must
  still produce its recorded misbehaviour. A failure means nft no longer
  misbehaves: revisit the Known difference, and let the form return to the
  schema (ADR 0010).
*/
{
  fixtures,
  helpers,
  lib,
  observations,
  ...
}:
let
  inherit (fixtures.nftMisbehaviour) cases;
  record = observations.nftMisbehaviour;
  version = helpers.nftVersion record;

  # An nft older than the case's `rejectedBefore` rejects the form instead,
  # and one from the case's `fixedFrom` on loads it as written.
  expectedOutput =
    case:
    if helpers.rejectedOn version case then
      case.rejection
    else if case ? fixedFrom && !(lib.versionOlder version case.fixedFrom) then
      case.fixed
    else
      case.misbehaviour;
in
lib.listToAttrs (
  map (
    case:
    lib.nameValuePair "testStillMisbehaves_${case.name}" (
      helpers.runStillMisbehaves (expectedOutput case) record.${case.name}
    )
  ) cases
)
// {
  testCaseNames = {
    expr = builtins.attrNames (helpers.caseRuns record);
    expected = [
      "add-handle-ignored"
      "add-rule-handle-ignored-on-json"
      "at-keyword-set-reference-fails-in-text"
      "chain-dev-without-hook"
      "chain-hook-without-type"
      "chain-policy-without-hook"
      "chain-prio-without-hook"
      "chain-type-without-hook"
      "chain-without-hook"
      "chain-without-prio"
      "chain-without-type"
      "constant-mark-value-fails-in-text"
      "counter-keyword-counter-name-fails-in-text"
      "day-datatype-fails-in-text"
      "delete-ct-count-aborts"
      "delete-ct-expectation-deletes-table"
      "delete-ct-timeout-fails"
      "delete-rule-handle-zero-deletes-every-rule"
      "delete-set-elem-deletes-whole-set"
      "delete-tunnel-aborts"
      "destroy-ct-count-aborts"
      "destroy-ct-expectation-deletes-table"
      "destroy-ct-timeout-unsupported"
      "destroy-rule-handle-zero-deletes-every-rule"
      "destroy-tunnel-aborts"
      "element-statements-ignored-on-json"
      "element-with-two-lifetimes-keeps-one"
      "element-zero-timeout-takes-default"
      "exthdr-offset-ignored"
      "hour-datatype-fails-in-text"
      "in-match-loads-exact-comparison"
      "integer-strings-misread-in-text"
      "keyword-element-loads-as-selector-in-text"
      "keyword-map-name-fails-in-text"
      "keyword-mark-value-loads-as-selector-in-text"
      "keyword-vmap-key-loads-as-selector-in-text"
      "list-ct-expectation-lists-table"
      "list-ct-timeout-aborts"
      "list-tunnel-aborts"
      "listed-meter-rejected-on-json"
      "match-right-element-aborts"
      "nat-interval-concat-loads-port-as-address"
      "number-reference-loads-as-name"
      "ordered-meta-hour-wraps-at-utc-midnight"
      "payload-l4proto-loads-header-field"
      "reset-before-another-command-resets-nothing"
      "reset-plural-before-another-command-resets-nothing"
      "reset-runs-only-the-last"
      "secpath-mark-value-loads-as-selector-in-text"
      "set-comment-ignored-on-json"
      "set-flag-loads-as-assignment-in-text"
      "statement-element-expires-dropped"
      "statement-fields-ignored-on-json"
      "synproxy-wscale-above-14-fails-in-text"
      "tunnel-dport-loads-as-sport"
      "wide-address-index-wraps-in-text"
      "wide-integers-truncated"
    ];
  };
}
