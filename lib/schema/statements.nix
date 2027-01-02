/*
  The statement schema. `readBack` builds the statements Read-back lists,
  over `expressions` that do the same: they add `xt`, which nft lists for
  a rule an xtables tool added but its JSON parser rejects as input, and
  they accept the `in` and `meta hour` matches that only a listing holds.
*/
{
  lib,
  internal,
  primitives,
  expressions,
  readBack ? false,
}:

let
  inherit (lib) mkOption types;
  inherit (internal)
    restrictedUnion
    submodule
    taggedUnion
    withInvariant
    ;
  inherit (import ./expression-keys.nix { inherit lib; }) isBitmaskKey;
  inherit (primitives)
    amountFits
    integerTypes
    limitFits
    limitFitsDescription
    listOrSingleton
    ;
  inherit (primitives.types)
    byteUnit
    flowOperator
    ipFamily
    limitRateUnit
    logFlag
    logLevel
    logPrefix
    matchOperator
    namedReference
    natFlag
    natTypeFlag
    nullLiteral
    queueFlag
    rejectType
    setOperator
    synproxyFlag
    timeUnit
    xtType
    ;
  expr = expressions.expression;

  /*
    The tags of an expression that reads the packet or its metadata, a
    key, which nft takes on the left of a match and never on the right.
    nft refuses a match whose left side holds no key ("No symbol type
    information", "has constant value") and one whose right side holds a
    key or a map lookup ("not allowed in context (RHS)", "must be
    constant"), so a swapped match fails to load.
  */
  keyTags = [
    "ct"
    "dccp option"
    "exthdr"
    "fib"
    "ip option"
    "ipsec"
    "jhash"
    "meta"
    "numgen"
    "osf"
    "payload"
    "rt"
    "sctp chunk"
    "socket"
    "symhash"
    "tcp option"
    "tunnel"
  ];

  # The operators that keep the datatype of their first operand.
  bitwiseTags = [
    "|"
    "^"
    "&"
  ];

  binaryOperatorTags = bitwiseTags ++ [
    "<<"
    ">>"
  ];

  # The one tag of a tagged expression, or null for any other value.
  tagOf =
    v:
    if builtins.isAttrs v && builtins.length (builtins.attrNames v) == 1 then
      builtins.head (builtins.attrNames v)
    else
      null;

  /*
    Whether `v` is a match's left side as nft loads it: a key, a binary
    operation on one, such as `meta mark & 255`, or a concatenation of
    such sides.
  */
  isKeySide =
    v:
    let
      tag = tagOf v;
      body = v.${tag};
    in
    tag != null
    && (
      builtins.elem tag keyTags
      || (
        builtins.elem tag binaryOperatorTags
        && builtins.isList body
        && body != [ ]
        && isKeySide (builtins.head body)
      )
      || (tag == "concat" && builtins.isList body && body != [ ] && lib.all isKeySide body)
    );

  # Whether `v` holds a key or a map lookup at any depth.
  holdsKey =
    v:
    let
      tag = tagOf v;
      holdsKeyIn =
        body:
        lib.any holdsKey (if builtins.isAttrs body then builtins.attrValues body else lib.toList body);
    in
    if builtins.isList v then
      lib.any holdsKey v
    else
      tag != null && (builtins.elem tag (keyTags ++ [ "map" ]) || holdsKeyIn v.${tag});

  /*
    Whether `v` holds an element outside a set's members. nft takes an
    `elem` as a set member, or as the key or value of a map member's
    pair, and nowhere else: as a match's right side, nftables 1.1.6
    aborts ("BUG: invalid expression type set element") and 1.1.7 fails,
    and as a mangle value 1.1.7 aborts.
  */
  holdsStrayElement =
    v:
    let
      tag = tagOf v;
      holdsIn =
        body:
        lib.any holdsStrayElement (
          if builtins.isAttrs body then builtins.attrValues body else lib.toList body
        );
      # An element in a member's place holds a stray one only in its value.
      inMemberPlace =
        part:
        if tagOf part == "elem" then holdsStrayElement (part.elem.val or null) else holdsStrayElement part;
      # A set member, or a map member's [ key value ] pair.
      inMember =
        member: if builtins.isList member then lib.any inMemberPlace member else inMemberPlace member;
    in
    if builtins.isList v then
      lib.any holdsStrayElement v
    else if tag == "elem" then
      true
    else if tag == "set" then
      lib.any inMember (lib.toList v.set)
    else
      tag != null && holdsIn v.${tag};

  # Whether `v` is a set: an anonymous set or a named set's `"@name"`.
  isSet = v: tagOf v == "set" || (builtins.isString v && lib.hasPrefix "@" v);

  # Whether `v` is a range or prefix expression, which nft never
  # linearizes through `netlink_gen_flagcmp`.
  isRangeOrPrefix =
    v:
    let
      tag = tagOf v;
    in
    tag == "range" || tag == "prefix";

  isMetaHour = v: tagOf v == "meta" && (v.meta.key or null) == "hour";

  # nft lists a cross-day `meta hour` range with `op = "in"`
  # (`src/netlink_delinearize.c`), and accepts `op = "in"` for any
  # `meta hour` range as a range match.
  isMetaHourRange = left: right: isMetaHour left && tagOf right == "range";

  # Whether nft reads a value compared with `v` as an hour: `v` is `meta
  # hour`, or an `&`, `|`, or `^` on it, which keeps the datatype of its
  # first operand. A shift yields an integer.
  comparesHour =
    v:
    let
      tag = tagOf v;
      body = v.${tag};
    in
    isMetaHour v
    || (
      builtins.elem tag bitwiseTags
      && builtins.isList body
      && body != [ ]
      && comparesHour (builtins.head body)
    );

  /*
    How many bare bitmask keys `v` holds as operands of `&`, `|`, and `^`,
    at any depth, `v` itself included.
  */
  countBitmaskKeys =
    v:
    let
      tag = tagOf v;
    in
    if isBitmaskKey v then
      1
    else if builtins.elem tag bitwiseTags then
      lib.foldl' (count: operand: count + countBitmaskKeys operand) 0 (lib.toList v.${tag})
    else
      0;

  /*
    Whether a match with `op = "in"` does what it says in nft:
    - set membership when `right` is a set or `"@name"` reference;
    - a `meta hour` range, which nft lists with `op = "in"` in Read-back
      and loads as a range match;
    - a flag test `(left & flags) != 0` on a bare bitmask key (`tcp flags`,
      `ct state`, `ct status`, `ct label`, or `ct event`), where `right` is
      no range or prefix.

    For any other key or a masked left side, nft loads an exact comparison
    instead of a flag test (a Known difference, ADR 0010).

    Read-back also accepts an operation that holds two bitmask keys, such
    as `ct state | (ct state & established)`. nft lists its flag test with
    `op = "in"` (`relational_binop_postprocess` in
    src/netlink_delinearize.c), though it loads that listing as an exact
    comparison. An operation on one bitmask key is never listed so, as nft
    folds its constant masks into the flags, and it lists a shift with `!=`.
  */
  isValidInMatch =
    left: right:
    isSet right
    || isMetaHourRange left right
    || (!(isRangeOrPrefix right) && (isBitmaskKey left || (readBack && countBitmaskKeys left >= 2)));

  /*
    Whether a match with `op` compares hours in order. nft subtracts the host's
    UTC offset from a clock time, modulo one day (`hour_type_parse` in
    src/meta.c), and corrects the wrap past midnight only for a range on
    bare `meta hour` (src/evaluate.c). So at UTC+1 `meta hour < "08:00"`
    loads as 00:00 to 07:00 UTC, which leaves out the hour from local
    midnight (a Known difference, ADR 0010). A number of seconds loads as
    seconds of the UTC day, which is no hour of the host's either. nft
    lists such a match, so Read-back takes it.
  */
  isOrderedHourMatch =
    op: left:
    builtins.elem op [
      "<"
      ">"
      "<="
      ">="
    ]
    && comparesHour left;

  # Its own name, as the generated schema tests read a type's name to
  # build a value it takes: a string, which `expr`'s name gives, isn't a
  # left side, while it is a right side, so `matchRight` keeps `expr`'s.
  matchLeft = types.addCheck expr isKeySide // {
    name = "matchLeft";
    description = "match left side: a key such as a payload, meta, or ct expression, an operation on one, or a concatenation of them";
  };

  matchRight = types.addCheck expr (v: !(holdsKey v || holdsStrayElement v)) // {
    description = "match right side: a value, with no payload, meta, ct, or other key, no map lookup, and no element outside a set";
  };

  mangleValue = types.addCheck expr (v: !(holdsStrayElement v)) // {
    description = "mangle value: an expression with no element outside a set";
  };

  # Whether `v` holds an element with a `timeout` or `expires` at any depth.
  holdsLifetime =
    v:
    if builtins.isList v then
      lib.any holdsLifetime v
    else
      builtins.isAttrs v
      && (
        (v.elem.timeout or null) != null
        || (v.elem.expires or null) != null
        || lib.any holdsLifetime (builtins.attrValues v)
      );

  /*
    An element that a `set`, `map`, or `meter` statement writes. nft sends
    the kernel only the element's own `timeout` (netlink_linearize.c). It
    drops its `expires`, and every lifetime of an element nested in it,
    without an error, so the entry would take the set's default timeout,
    or never expire (ADR 0010). A value that is no expression fails with
    `expr`'s own description.
  */
  statementElement =
    withInvariant
      "statement element: an expression without `expires` or a lifetime on a nested element, which nft drops in a statement; set its `timeout` instead"
      (
        v:
        if tagOf v == "elem" then
          (v.elem.expires or null) == null && !holdsLifetime (v.elem.val or null)
        else
          !holdsLifetime v
      )
      expr;

  # The value a `map` statement writes. nft drops its `expires` too, and
  # refuses its `timeout` ("Data expression timeouts are not supported").
  statementMapValue =
    withInvariant
      "map statement value: an expression without `timeout` or `expires`; give the key a `timeout` instead"
      (v: !holdsLifetime v)
      expr;

  # nft's parser takes these keys in a mangle statement (CTX_F_MANGLE);
  # any other fails with "Invalid mangle statement key".
  mangleKey = expressions.expressionOf [
    "ct"
    "ip option"
    "meta"
    "payload"
    "sctp chunk"
    "tcp option"
  ];

  # A reference to a named stateful object: its name, or a map expression
  # that selects the name (`quota name tcp dport map { … }`).
  objectRef = types.either types.str (expressions.expressionOf [ "map" ]);
  refOrInline = internal.refOrInline objectRef;

  # nft lists a log, masquerade, redirect, queue or reject statement with
  # no options as a null body (src/json.c), and its JSON parser loads that
  # body back, so the body of each takes null.
  orNull = types.either nullLiteral;

  # A translation body that names an address or a port: nft refuses an
  # empty tproxy, and the kernel an snat or dnat with neither. `rule` is a
  # further rule on the body, which `ruleDescription` adds to the error.
  addressOrPort =
    {
      name,
      rule ? _: true,
      ruleDescription ? "",
    }:
    options:
    internal.discriminatedSubmodule {
      inherit options;
      invariant = body: ((body.addr or null) != null || (body.port or null) != null) && rule body;
      description = "${name} body with addr or port${ruleDescription}";
    };

  # Whether `addr` is a lookup in an anonymous map that maps to a
  # concatenation, such as `{ 10.0.0.1 : 192.0.2.1 . 80 }`.
  mapsToConcatenation =
    addr:
    let
      data = if tagOf addr == "map" then addr.map.data or null else null;
      mapsPair =
        element: builtins.isList element && element != [ ] && tagOf (lib.last element) == "concat";
    in
    tagOf data == "set" && lib.any mapsPair (lib.toList data.set);

  /*
    Whether an snat or dnat gives the `interval` type flag for an address
    concatenated with a port: beside the `concat` flag, or on a map to
    such pairs, for which nft sets `concat` itself. nft sets `interval`
    too when the map's data holds a range, and keeps a given one when it
    holds none: an IPv4 rule then loads with the port as the end of an
    address range and translates no port (a Known difference, ADR 0010),
    and an IPv6 rule fails to load. A map named by reference doesn't show
    its data, so only the flags are checked there.
  */
  isIntervalOnConcatenation =
    body:
    let
      hasTypeFlag =
        flag: (body.type_flags or null) != null && builtins.elem flag (lib.toList body.type_flags);
    in
    hasTypeFlag "interval" && (hasTypeFlag "concat" || mapsToConcatenation (body.addr or null));

  # The inline forms of the stateful statements; their bodies below add
  # the reference forms, and `statefulBodiesByTag` holds these alone.
  counterInline = internal.discriminatedSubmodule {
    requireKeys = [
      "packets"
      "bytes"
    ];
    description = "inline counter with packets and bytes";
    options = {
      packets = mkOption {
        type = types.ints.unsigned;
        description = "initial packet counter";
      };
      bytes = mkOption {
        type = types.ints.unsigned;
        description = "initial byte counter";
      };
    };
  };

  quotaInline = internal.discriminatedSubmodule {
    invariant =
      body:
      amountFits "uint64" (body.val_unit or null) (body.val or null)
      && amountFits "uint64" (body.used_unit or null) (body.used or null);
    description = "inline quota whose val and used each fit a 64-bit byte count";
    options = {
      val = mkOption {
        type = types.ints.unsigned;
        description = "quota value";
      };
      val_unit = mkOption {
        type = types.nullOr byteUnit;
        default = null;
        description = "unit of val; defaults to bytes";
      };
      used = mkOption {
        type = types.nullOr types.ints.unsigned;
        default = null;
        description = "initial used value";
      };
      used_unit = mkOption {
        type = types.nullOr byteUnit;
        default = null;
        description = "unit of used; defaults to bytes";
      };
      inv = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "invert match semantics";
      };
    };
  };

  # Inline limit: `rate` and `per` are required together (parser_json.c:2084).
  limitInline = internal.discriminatedSubmodule {
    invariant = limitFits;
    description = "inline limit ${limitFitsDescription}";
    options = {
      rate = mkOption {
        type = types.ints.positive;
        description = "rate value";
      };
      per = mkOption {
        type = timeUnit;
        description = "time unit (required for inline form)";
      };
      rate_unit = mkOption {
        type = types.nullOr limitRateUnit;
        default = null;
        description = "unit of rate; defaults to packets";
      };
      burst = mkOption {
        type = types.nullOr integerTypes.limitBurst;
        default = null;
        description = "burst value; defaults to 0";
      };
      burst_unit = mkOption {
        type = types.nullOr byteUnit;
        default = null;
        description = ''
          unit of a byte rate's burst; defaults to bytes. nft ignores it on
          a packet-rate limit
        '';
      };
      inv = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "invert match semantics";
      };
    };
  };

  lastInline = submodule {
    options.used = mkOption {
      type = types.int;
      description = "time in ms since last match (-1 = never matched)";
    };
  };

  # The inline forms of the ct count and synproxy statements; their
  # bodies below add the reference forms.
  ctCountInline = submodule {
    options = {
      val = mkOption {
        type = integerTypes.ctCount;
        description = "connection count threshold";
      };
      inv = mkOption {
        type = types.nullOr types.bool;
        default = null;
        description = "invert match semantics";
      };
    };
  };

  /*
    nft's parser reads the statement's `mss`, `wscale`, and `flags` each
    optionally (json_parse_synproxy_stmt), and lists a statement with
    only some of them, but rejects one with none ("Malformed object").
    The synproxy object requires `mss` and `wscale`.
  */
  synproxyInline = internal.discriminatedSubmodule {
    invariant =
      body:
      lib.any (field: (body.${field} or null) != null) [
        "mss"
        "wscale"
        "flags"
      ];
    description = "synproxy body with mss, wscale, or flags";
    options = {
      mss = mkOption {
        type = types.nullOr integerTypes.synproxyMss;
        default = null;
        description = "maximum segment size";
      };
      wscale = mkOption {
        type = types.nullOr integerTypes.synproxyWscale;
        default = null;
        description = "window scale";
      };
      flags = mkOption {
        type = types.nullOr (listOrSingleton synproxyFlag);
        default = null;
        description = "synproxy option flags";
      };
    };
  };

  # Tag → inline body of each Stateful statement. The one list of their
  # tags: `statefulStatement`, the keys of a Read-back element, and the text
  # renderer's Refusal of them all read it.
  statefulBodiesByTag = {
    counter = types.either nullLiteral counterInline;
    quota = quotaInline;
    limit = limitInline;
    "ct count" = ctCountInline;
    last = types.either nullLiteral lastInline;
  };

  /*
    A Stateful statement, as nft's `STMT_F_STATEFUL` marks one: an inline
    counter, quota, limit, ct count, or last. The `stmt` of a set, a map,
    a set or map statement, and a meter takes only these: nft's parser
    rejects any other statement in a set's ("Unsupported set statements
    array"), and its evaluator in a meter's ("meter statement must be
    stateful"). A Reference is no Stateful statement. Taking any
    statement also made the schema a cycle, through the set, map, and
    meter bodies, which overflowed the stack when NixOS rendered the
    documentation of a statement-typed option.
  */
  statefulStatement = restrictedUnion {
    api = "statefulStatement";
    noun = "statement";
    label = "stateful statement";
    bodiesByTag = statefulBodiesByTag;
  } (builtins.attrNames statefulBodiesByTag);

  # A vmap's data: a named map, or an anonymous map whose values are
  # verdicts.
  vmapData =
    types.addCheck expressions.mapDataExpression (
      data:
      !(builtins.isAttrs data && builtins.isList (data.set or null)) || expressions.verdictPairs data.set
    )
    // {
      description = "verdict map data (a named map's \"@name\", or an anonymous map { set = [ [ key verdict ] … ]; } whose values are verdicts, such as { accept = null; })";
    };

  bodies = rec {
    # jump and goto take the same body as the verdict expressions.
    inherit (expressions) verdictTargetBody;

    matchBody = internal.discriminatedSubmodule {
      invariant =
        body:
        let
          op = body.op or null;
          left = body.left or null;
        in
        (op != "in" || isValidInMatch left (body.right or null))
        && (readBack || !(isOrderedHourMatch op left));
      description = "match body that compares `meta hour` with no `<`, `>`, `<=`, or `>=`, which cover other hours on a host outside UTC (write a range, as in `eq fields.meta.hour (expr.range \"00:00\" \"07:59:59\")`), and whose `in` operator tests a bare bitmask key (`tcp flags`, `ct state`, `ct status`, `ct label`, or `ct event`) against flags, matches a set or set reference, or matches a `meta hour` range; for any other key or a masked left side, write `op = \"!=\"` with `left = { \"&\" = [ key flags ]; }` and `right = 0` (or `ne (expr.bitAnd key flags) 0` in the DSL, combining several flags with `expr.bitOr`; for `ct label`, test bare `ct label` directly since nft reads `0` as bit 0)";
      options = {
        left = mkOption {
          type = matchLeft;
          description = "left-hand expression";
        };
        right = mkOption {
          type = matchRight;
          description = "right-hand expression";
        };
        op = mkOption {
          type = matchOperator;
          description = "comparison operator";
        };
      };
    };

    /*
      Counter: parser_json.c:1894-1920 accepts null (emitted by stateless
      output), an inline `{ packets; bytes; }`, or a reference to a named
      counter. The inline form needs both fields: any other object is
      parsed as a reference and fails.
    */
    counterBody = types.oneOf [
      nullLiteral
      (refOrInline counterInline)
    ];

    mangleBody = submodule {
      options = {
        key = mkOption {
          type = mangleKey;
          description = "payload/meta/ct field to change";
        };
        value = mkOption {
          type = mangleValue;
          description = "new value";
        };
      };
    };

    quotaBody = refOrInline quotaInline;

    limitBody = refOrInline limitInline;

    fwdBody = submodule {
      options = {
        dev = mkOption {
          type = expr;
          description = "interface to forward on";
        };
        family = mkOption {
          type = types.nullOr ipFamily;
          default = null;
          description = "address family of addr";
        };
        addr = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "destination address";
        };
      };
    };

    dupBody = submodule {
      options = {
        addr = mkOption {
          type = expr;
          description = "destination address, or the interface name in a netdev table";
        };
        dev = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "duplicate on interface";
        };
      };
    };

    natBody =
      addressOrPort
        {
          name = "snat/dnat";
          rule = body: !isIntervalOnConcatenation body;
          ruleDescription = ", and with no `interval` type flag for a concatenation (leave it out: nft derives it from a map's ranges)";
        }
        {
          addr = mkOption {
            type = types.nullOr expr;
            default = null;
            description = "address to translate to";
          };
          family = mkOption {
            type = types.nullOr ipFamily;
            default = null;
            description = "family of addr (required in inet)";
          };
          port = mkOption {
            type = types.nullOr expr;
            default = null;
            description = "port to translate to";
          };
          flags = mkOption {
            type = types.nullOr (listOrSingleton natFlag);
            default = null;
            description = ''
              NAT mapping flags (random/fully-random/persistent/netmap)
            '';
          };
          type_flags = mkOption {
            type = types.nullOr (listOrSingleton natTypeFlag);
            default = null;
            description = "NAT range semantics (interval/prefix/concat)";
          };
        };

    masqueradeBody = orNull (submodule {
      options = {
        port = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "masquerade/redirect to port";
        };
        flags = mkOption {
          type = types.nullOr (listOrSingleton natFlag);
          default = null;
          description = "masquerade/redirect flags";
        };
      };
    });

    # A code needs an ICMP type. nft rejects one on a TCP reset ("No symbol
    # type information"), and ignores one without a type, loading its
    # default answer.
    rejectBody = orNull (
      internal.discriminatedSubmodule {
        invariant =
          body:
          (body.expr or null) == null
          || builtins.elem (body.type or null) [
            "icmp"
            "icmpv6"
            "icmpx"
          ];
        description = "reject body whose ICMP code needs the type `icmp`, `icmpv6`, or `icmpx`";
        options = {
          type = mkOption {
            type = types.nullOr rejectType;
            default = null;
            description = "reject mechanism";
          };
          expr = mkOption {
            type = types.nullOr expr;
            default = null;
            description = "ICMP code (when type is icmp/icmpx/icmpv6)";
          };
        };
      }
    );

    setBody = submodule {
      options = {
        op = mkOption {
          type = setOperator;
          description = "operation on the set (add/update/delete)";
        };
        elem = mkOption {
          type = statementElement;
          description = "element to add/update/delete";
        };
        set = mkOption {
          type = namedReference;
          description = "set reference (\"@name\")";
        };
        stmt = mkOption {
          type = types.nullOr (types.listOf statefulStatement);
          default = null;
          description = "stateful statements to attach on add/update";
        };
      };
    };

    # `map` statement: dynamic map modification (distinct from vmap).
    mapBody = submodule {
      options = {
        op = mkOption {
          type = setOperator;
          description = "operation (add/update/delete)";
        };
        elem = mkOption {
          type = statementElement;
          description = "key expression";
        };
        data = mkOption {
          type = statementMapValue;
          description = "value expression";
        };
        map = mkOption {
          type = namedReference;
          description = "map reference (\"@name\")";
        };
        stmt = mkOption {
          type = types.nullOr (types.listOf statefulStatement);
          default = null;
          description = "stateful statements attached to the element";
        };
      };
    };

    /*
      nft logs to a group or at a level with flags, not both ("level and
      group are mutually exclusive", "flags and group are mutually
      exclusive"). It sends a snaplen and a queue threshold only with a
      group, and drops them from any other log.
    */
    logBody = orNull (
      internal.discriminatedSubmodule {
        invariant =
          body:
          if (body.group or null) == null then
            (body.snaplen or null) == null && (body."queue-threshold" or null) == null
          else
            (body.level or null) == null && (body.flags or null) == null;
        description = "log body whose `group` excludes `level` and `flags`, and whose `snaplen` and `queue-threshold` need a `group`";
        options = {
          prefix = mkOption {
            type = types.nullOr logPrefix;
            default = null;
            description = "log prefix";
          };
          group = mkOption {
            type = types.nullOr integerTypes.logGroup;
            default = null;
            description = "log group";
          };
          snaplen = mkOption {
            type = types.nullOr integerTypes.logSnaplen;
            default = null;
            description = "bytes of each packet to log; needs a group";
          };
          "queue-threshold" = mkOption {
            type = types.nullOr integerTypes.logQueueThreshold;
            default = null;
            description = "packets to queue before sending; needs a group";
          };
          level = mkOption {
            type = types.nullOr logLevel;
            default = null;
            description = "log level; defaults to warn";
          };
          flags = mkOption {
            type = types.nullOr (listOrSingleton logFlag);
            default = null;
            description = "log flags";
          };
        };
      }
    );

    meterBody = submodule {
      options = {
        name = mkOption {
          type = types.str;
          description = "meter name";
        };
        key = mkOption {
          type = statementElement;
          description = "meter key";
        };
        stmt = mkOption {
          type = statefulStatement;
          description = "stateful statement each key runs";
        };
        size = mkOption {
          type = types.nullOr integerTypes.meterSize;
          default = null;
          description = "maximum number of keys tracked";
        };
      };
    };

    queueBody = orNull (submodule {
      options = {
        num = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "queue number or range (optional — parser_json.c:2831)";
        };
        flags = mkOption {
          type = types.nullOr (listOrSingleton queueFlag);
          default = null;
          description = "queue flags";
        };
      };
    });

    vmapBody = submodule {
      options = {
        key = mkOption {
          type = expr;
          description = "map key";
        };
        data = mkOption {
          type = vmapData;
          description = "key → verdict mapping expression";
        };
      };
    };

    # Inline `{ val; inv? }`, or (nftables 1.1.7+) a reference to a named
    # `ct count` object (parser_json.c json_parse_connlimit_stmt).
    ctCountBody = refOrInline ctCountInline;

    xtBody = submodule {
      options = {
        type = mkOption {
          type = xtType;
          description = "xtables kind";
        };
        name = mkOption {
          type = types.str;
          description = "xtables extension name";
        };
      };
    };

    lastBody = types.either nullLiteral lastInline;

    flowBody = submodule {
      options = {
        op = mkOption {
          type = flowOperator;
          description = "flow offload operation (only \"add\" accepted)";
        };
        flowtable = mkOption {
          type = namedReference;
          description = "flowtable reference (\"@name\")";
        };
      };
    };

    tproxyBody = addressOrPort { name = "tproxy"; } {
      family = mkOption {
        type = types.nullOr ipFamily;
        default = null;
        description = "address family";
      };
      addr = mkOption {
        type = types.nullOr expr;
        default = null;
        description = "address to redirect to";
      };
      port = mkOption {
        type = types.nullOr expr;
        default = null;
        description = "port to redirect to";
      };
    };

    # synproxy statement: null (empty), a Reference, or an inline config.
    # The Reference comes before the anonymous submodule, which would
    # otherwise claim a map expression.
    synproxyBody = types.oneOf [
      nullLiteral
      objectRef
      synproxyInline
    ];

    /*
      reset statement (TCP option strip): nft's parser takes only a tcp
      option expression (json_parse_optstrip_stmt), and sends the kernel
      only the option's kind, so a field, a bit range, or one block of
      `sack` would strip the whole option. nft lists a kind it has no name
      for as `base` with an empty range. `sack0` is nft's other name for
      `sack`.
    */
    resetBody = taggedUnion {
      "tcp option" =
        internal.withInvariant
          "whole TCP option, with no `field`, bit range, or single SACK block (`sack1` to `sack3`): nft strips the whole option (give a kind without a name as `base`, with `offset` and `len` 0)"
          (
            option:
            (option.field or null) == null
            && (option.offset or 0) == 0
            && (option.len or 0) == 0
            && !(builtins.elem (option.name or null) [
              "sack1"
              "sack2"
              "sack3"
            ])
          )
          expressions.bodiesByTag."tcp option";
    };

    # ct helper, ct timeout, ct expectation, secmark, and tunnel name an
    # object: nft parses each body into an objref statement's expression
    # (src/parser_json.c), the object's name or a map that selects it.
    objectReferenceBody = objectRef;

    /*
      Map of tag → body type. Single source of truth for the full
      `statement` attrTag union and the `statementOf` Restricted type
      helper — adding a new statement tag here participates in both without
      drift. Kept inside `bodies` (rather than alongside it) so the
      body submodules above are in scope without qualification.
    */
    bodiesByTag = {
      # Verdicts
      accept = nullLiteral;
      drop = nullLiteral;
      continue = nullLiteral;
      return = nullLiteral;
      notrack = nullLiteral;
      jump = verdictTargetBody;
      goto = verdictTargetBody;
      # Core statements
      match = matchBody;
      counter = counterBody;
      mangle = mangleBody;
      quota = quotaBody;
      limit = limitBody;
      fwd = fwdBody;
      dup = dupBody;
      snat = natBody;
      dnat = natBody;
      masquerade = masqueradeBody;
      redirect = masqueradeBody;
      reject = rejectBody;
      set = setBody;
      map = mapBody;
      log = logBody;
      "ct helper" = objectReferenceBody;
      "ct timeout" = objectReferenceBody;
      "ct expectation" = objectReferenceBody;
      meter = meterBody;
      queue = queueBody;
      vmap = vmapBody;
      "ct count" = ctCountBody;
      # Statements found in parser_json.c but absent from the in-repo adoc:
      last = lastBody;
      flow = flowBody;
      tproxy = tproxyBody;
      synproxy = synproxyBody;
      reset = resetBody;
      secmark = objectReferenceBody;
      tunnel = objectReferenceBody;
    }
    // lib.optionalAttrs readBack { xt = xtBody; };

    statement = taggedUnion bodiesByTag;

    /*
      `statementOf : [ String ] -> Type` — restrict a `statement`-typed
      field to chosen statement tags, a Restricted type, validated at
      `evalModules` time. Each element of `tags` names a tag in the
      `statement` union (see `attrNames` of the statement attrTag).

      Use cases: a downstream "match-only" slot
      (`statementOf [ "match" ]`) or a verdict-only slot
      (`statementOf [ "accept" "drop" "jump" "goto" "return" "continue" ]`).
      Throws at *type construction* time on unknown tags so typos
      surface immediately rather than at module evaluation.

      The result is `types.attrTag` of the requested tags, with
      `description` overridden to name the allowed tags so error
      messages read "value is not of type `statement (one of: "match")'"
      instead of the generic "attribute-tagged union".
    */
    statementOf = restrictedUnion {
      api = "types.statementOf";
      noun = "statement";
      label = "statement";
      inherit bodiesByTag;
    };
  };
in
{
  inherit (bodies) bodiesByTag statement statementOf;
  inherit statefulBodiesByTag statefulStatement;
  # The DSL's match operators tell swapped matches, sets, ranges or
  # prefixes, and comparisons of hours apart with these.
  inherit
    comparesHour
    isKeySide
    isRangeOrPrefix
    isSet
    ;
  all = removeAttrs bodies [
    "bodiesByTag"
    "statement"
    "statementOf"
  ];
}
