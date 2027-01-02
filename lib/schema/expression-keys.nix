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
  - `bitmask`: `true` for a key whose nft datatype has `bitmask_type` as
    its basetype, so nft linearizes `op = "in"` as `(left & flags) != 0`
    and takes a bare list of flags for it in JSON (expr_evaluate_list);
  - `quote`: how text writes a string the key is compared with or keyed
    by. Without it, the string renders bare. It is one of:
    - `"ifname"`: quoted, as an interface name;
    - `"string"`: quoted, as the value of a key with any other string;
    - `"symbol"`: quoted, for a key whose value nft parses from the
      symbol itself, unless it is a word that nft's JSON parser reads as a
      number, such as `tcp` (`constantWords` in lib/text/expressions.nix).

  Text quotes a string when nft's lexer would read it as something else
  than JSON's symbol. That covers every key with a string value, and each
  key whose value nft parses from the symbol in its own syntax: `010` is
  10 to `iif`, `skuid`, or `hour`, but the lexer reads a bare `010` as the
  octal 8, as nft reads it for every key without a `quote`. The
  Integration cases `expression-keys-misread-value`,
  `operations-misread-value`, and `prefixes-misread-value` load `010` for
  every key that takes it, through JSON and text, so they fail when such a
  key lacks its `quote`. Only `priority` reads `010` alike both ways and
  still needs one, as in `1e5`, which `expression-key-values` loads.

  Payload fields and datatypes have a `quote` for the same reason
  (`payloadQuotes` and `datatypeQuotes`).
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
        quote = "symbol";
      }
      { key = "mark"; }
      {
        key = "iif";
        quote = "symbol";
      }
      {
        key = "iifname";
        quote = "ifname";
      }
      { key = "iiftype"; }
      {
        key = "oif";
        quote = "symbol";
      }
      {
        key = "oifname";
        quote = "ifname";
      }
      { key = "oiftype"; }
      {
        key = "skuid";
        quote = "symbol";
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
        quote = "symbol";
      }
      { key = "day"; }
      {
        key = "hour";
        quote = "symbol";
      }
      { key = "secmark"; }
      {
        key = "sdif";
        quote = "symbol";
      }
      {
        key = "sdifname";
        quote = "ifname";
      }
      { key = "broute"; }
      {
        key = "ibrhwaddr";
        quote = "symbol";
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
      {
        key = "state";
        bitmask = true;
      }
      { key = "direction"; }
      {
        key = "status";
        bitmask = true;
      }
      { key = "mark"; }
      {
        key = "expiration";
        quote = "symbol";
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
      {
        key = "label";
        bitmask = true;
      }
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
      {
        key = "event";
        bitmask = true;
      }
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
        quote = "symbol";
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

  # The payload fields with a `quote`, by protocol: the hardware addresses,
  # which nft parses in base 16, so `010` ends in `10`. The
  # `hardware-addresses-misread-value` Integration case loads them.
  payloadQuotes = {
    ether = {
      daddr = "symbol";
      saddr = "symbol";
    };
    arp = {
      "daddr ether" = "symbol";
      "saddr ether" = "symbol";
    };
  };

  # The payload fields whose datatype has `bitmask_type` as its basetype
  # (src/proto.c: `tcp_flag_type`). `comp flags` and `vxlan flags` use
  # `bitmask_type` directly, whose basetype is `integer_type`, so nft
  # loads an exact comparison for them instead of a flag test.
  payloadBitmaskFields = {
    tcp.flags = true;
  };

  # The datatypes with a `quote`, as a set or map names them. The
  # `declared-types-misread-value` Integration case loads `010` for every
  # datatype that takes it.
  datatypeQuotes = {
    ether_addr = "symbol";
    iface_index = "symbol";
    ifname = "ifname";
    time = "symbol";
    uid = "symbol";
  };

  # The datatypes whose basetype is `bitmask_type`, as a set or map names
  # them: those of `payloadBitmaskFields` and the ct keys with `bitmask`.
  bitmaskDatatypes = [
    "ct_event"
    "ct_label"
    "ct_state"
    "ct_status"
    "tcp_flag"
  ];

  # The keys of `tag` whose entry satisfies `predicate`, in nft's order.
  keysWhere = predicate: tag: map (entry: entry.key) (builtins.filter predicate entriesByTag.${tag});

  # The attribute `name` of each key's entry, or `default`, by tag and key,
  # an alias's being its target's.
  entryValuesByTag =
    name: default:
    lib.mapAttrs (
      _: entries:
      let
        entryByKey = lib.listToAttrs (map (entry: lib.nameValuePair entry.key entry) entries);
      in
      lib.mapAttrs (key: entry: entryByKey.${entry.aliasOf or key}.${name} or default) entryByKey
    ) entriesByTag;

  # What `byTag` records for the key of `expression`, or `byProtocol` for
  # its payload field, or `default`. Takes any value, as a Raw attrset
  # reaches the renderer unvalidated.
  lookupExpression =
    {
      byTag,
      byProtocol,
      default,
    }:
    expression:
    let
      tags = if builtins.isAttrs expression then builtins.attrNames expression else [ ];
      tag = builtins.head tags;
      body = expression.${tag};
      key = body.${if tag == "fib" then "result" else "key"} or null;
      protocol = body.protocol or null;
      field = body.field or null;
    in
    if builtins.length tags != 1 then
      default
    else if tag == "payload" && builtins.isString protocol && builtins.isString field then
      byProtocol.${protocol}.${field} or default
    else if builtins.isString key then
      byTag.${tag}.${key} or default
    else
      default;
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

  # Whether `datatype` has `bitmask_type` as its basetype.
  isBitmaskDatatype = datatype: builtins.isString datatype && builtins.elem datatype bitmaskDatatypes;

  /*
    Whether `expression` is a bare key whose nft datatype has
    `bitmask_type` as its basetype: `payloadBitmaskFields` (`tcp flags`,
    named or inner-tunnel) and the ct keys with `bitmask` (`state`,
    `status`, `label`, and `event`). `netlink_gen_relational`
    (src/netlink_linearize.c) emits a flag test `(left & flags) != 0` for
    `op = "in"` only for these keys and never for a binary operation on
    one.
  */
  isBitmaskKey =
    let
      hasBitmask = lookupExpression {
        byTag = entryValuesByTag "bitmask" false;
        byProtocol = payloadBitmaskFields;
        default = false;
      };
    in
    expression: hasBitmask expression && (expression.ct.dir or null) == null;

  # The `quote` of a datatype's strings, or null. Takes any value, as
  # `lookupExpression` does.
  quoteOfDatatype =
    datatype: if builtins.isString datatype then datatypeQuotes.${datatype} or null else null;

  # The `quote` of a string that `expression` is compared with or keyed by,
  # or null when it renders bare or the expression has no key here.
  quoteOf = lookupExpression {
    byTag = entryValuesByTag "quote" null;
    byProtocol = payloadQuotes;
    default = null;
  };
}
