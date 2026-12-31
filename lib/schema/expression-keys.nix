/*
  The keys of the meta, ct, fib, and osf expressions, in nft's order, each
  with the facts the schema, the DSL, and the text renderer need about it.
  An entry holds:
  - `key`: the key as nft's JSON spells it;
  - `aliasOf`: the key it is an alias of, which nft lists in its place. An
    alias has no Field leaf, and takes its other facts from that key;
  - `direction`: `"optional"` or `"required"` for a ct key nft's JSON
    parser takes a direction for (ct_dir_keys in json_parse_ct_expr). It
    fails any other with one ("Direction not supported by CT key"), and
    `nft -c -j` (1.1.7) fails a required one without ("Invalid argument");
  - `quote`: how text writes a string the key is compared with or keyed
    by, `"ifname"` for an interface name and `"string"` for any other
    quoted string. Without it, the string renders bare.

  Text quotes a string when nft's lexer would read it as something else
  than JSON's symbol. That covers every key with a string value, and each
  key whose value nft parses from the symbol itself, in its own syntax:
  `010` is 10 to `iif`, `skuid`, or `hour`, but the lexer reads a bare
  `010` as the octal 8, as nft reads it for every key without a `quote`.
  The `expression-keys-misread-value` Integration case compares every key
  that takes `010` with it, through JSON and text, so it fails when such a
  key lacks its `quote`. Only `priority` reads `010` alike both ways and
  still needs one, as in `1e5`, which `expression-key-values` loads.
*/
{ lib }:

let
  entriesByTag = {
    # meta_templates[] in src/meta.c, then the aliases meta_key_parse takes
    # for backwards compatibility.
    meta = [
      { key = "length"; }
      { key = "protocol"; }
      { key = "nfproto"; }
      { key = "l4proto"; }
      {
        key = "priority";
        quote = "string";
      }
      { key = "mark"; }
      {
        key = "iif";
        quote = "string";
      }
      {
        key = "iifname";
        quote = "ifname";
      }
      { key = "iiftype"; }
      {
        key = "oif";
        quote = "string";
      }
      {
        key = "oifname";
        quote = "ifname";
      }
      { key = "oiftype"; }
      {
        key = "skuid";
        quote = "string";
      }
      { key = "skgid"; }
      { key = "nftrace"; }
      { key = "rtclassid"; }
      {
        key = "ibrname";
        quote = "ifname";
      }
      {
        key = "obrname";
        quote = "ifname";
      }
      { key = "pkttype"; }
      { key = "cpu"; }
      { key = "iifgroup"; }
      { key = "oifgroup"; }
      { key = "cgroup"; }
      { key = "random"; }
      { key = "ipsec"; }
      # A link kind, such as `bridge`, which can hold bytes an interface
      # name can't, such as `:`.
      {
        key = "iifkind";
        quote = "string";
      }
      {
        key = "oifkind";
        quote = "string";
      }
      { key = "ibrpvid"; }
      { key = "ibrvproto"; }
      {
        key = "time";
        quote = "string";
      }
      { key = "day"; }
      {
        key = "hour";
        quote = "string";
      }
      { key = "secmark"; }
      {
        key = "sdif";
        quote = "string";
      }
      {
        key = "sdifname";
        quote = "ifname";
      }
      { key = "broute"; }
      {
        key = "ibrhwaddr";
        quote = "string";
      }
      {
        key = "ibriport";
        aliasOf = "ibrname";
      }
      {
        key = "obriport";
        aliasOf = "obrname";
      }
      {
        key = "secpath";
        aliasOf = "ipsec";
      }
    ];

    # ct_templates[] in src/ct.c, the keys json_parse_ct_expr looks up.
    ct = [
      { key = "state"; }
      { key = "direction"; }
      { key = "status"; }
      { key = "mark"; }
      {
        key = "expiration";
        quote = "string";
      }
      {
        key = "helper";
        quote = "string";
      }
      {
        key = "l3proto";
        direction = "optional";
      }
      {
        key = "saddr";
        direction = "required";
      }
      {
        key = "daddr";
        direction = "required";
      }
      {
        key = "protocol";
        direction = "optional";
      }
      {
        key = "proto-src";
        direction = "required";
      }
      {
        key = "proto-dst";
        direction = "required";
      }
      { key = "label"; }
      {
        key = "bytes";
        direction = "optional";
      }
      {
        key = "packets";
        direction = "optional";
      }
      {
        key = "avgpkt";
        direction = "optional";
      }
      {
        key = "zone";
        direction = "optional";
      }
      { key = "event"; }
      {
        key = "ip saddr";
        direction = "required";
      }
      {
        key = "ip daddr";
        direction = "required";
      }
      {
        key = "ip6 saddr";
        direction = "required";
      }
      {
        key = "ip6 daddr";
        direction = "required";
      }
      { key = "secmark"; }
      { key = "id"; }
    ];

    # The results of json_parse_fib_expr. `check` is the predicate form: it
    # resolves to NFT_FIB_RESULT_OIF with the NFT_FIB_F_PRESENT flag set
    # ("does this route exist?" rather than a value lookup).
    fib = [
      {
        key = "oif";
        quote = "string";
      }
      {
        key = "oifname";
        quote = "ifname";
      }
      { key = "type"; }
      { key = "check"; }
    ];

    # json_parse_osf_expr takes `name` (the default lookup) and `version`
    # (which sets NFT_OSF_F_VERSION). Text parses a fingerprint, such as
    # `Linux:3.0`, only quoted.
    osf = [
      {
        key = "name";
        quote = "string";
      }
      {
        key = "version";
        quote = "string";
      }
    ];
  };

  # The keys of `tag` whose entry satisfies `predicate`, in nft's order.
  keysWhere = predicate: tag: map (entry: entry.key) (builtins.filter predicate entriesByTag.${tag});

  # Each key's `quote`, or null, an alias's being its target's.
  quotesByTag = lib.mapAttrs (
    _: entries:
    let
      entryByKey = lib.listToAttrs (map (entry: lib.nameValuePair entry.key entry) entries);
    in
    lib.mapAttrs (key: entry: entryByKey.${entry.aliasOf or key}.quote or null) entryByKey
  ) entriesByTag;
in
{
  # Every key by expression tag: the values of the schema's enums.
  keysByTag = lib.mapAttrs (tag: _: keysWhere (_: true) tag) entriesByTag;

  # The keys with a Field leaf, by tag: those nft loads without a
  # Refinement, but its aliases. A fib result has none, as nft fails a
  # lookup without `saddr` or `daddr` among its flags.
  leafKeysByTag = lib.genAttrs [
    "ct"
    "meta"
    "osf"
  ] (keysWhere (entry: !(entry ? aliasOf) && (entry.direction or null) != "required"));

  # The ct keys that take a direction, and those that need one.
  ctDirKeys = keysWhere (entry: entry ? direction) "ct";
  ctKeysNeedingDir = keysWhere (entry: (entry.direction or null) == "required") "ct";

  /*
    How text quotes a string that `expression` is compared with or keyed
    by: `"ifname"`, `"string"`, or null when it renders bare or the
    expression has no key here. Takes any value, as a Raw attrset reaches
    the renderer unvalidated.
  */
  quoteOf =
    expression:
    let
      tags = if builtins.isAttrs expression then builtins.attrNames expression else [ ];
      tag = builtins.head tags;
      key = expression.${tag}.${if tag == "fib" then "result" else "key"} or null;
    in
    if builtins.length tags == 1 && builtins.isString key then
      quotesByTag.${tag}.${key} or null
    else
      null;
}
