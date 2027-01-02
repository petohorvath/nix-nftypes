{
  lib,
  internal,
  primitives,
  # Lazy reference to the sibling `statements` module. Only
  # `.statefulBodiesByTag` is consumed (by the statement keys of `elemBody`
  # and `elemReadBackBody`), and the access is deferred until one of those
  # types is used, breaking what would otherwise be a load-order cycle:
  # `statements.nix` already imports from this file (statements consume
  # `expr`), so a direct import in the other direction would deadlock.
  # `lib/default.nix` ties the knot via mutually-recursive let bindings.
  statements,
}:

let
  inherit (lib) mkOption types;
  inherit (internal)
    discriminatedSubmodule
    listOfLen
    listOfMinLen
    restrictedUnion
    submodule
    taggedUnion
    ;
  inherit (import ../word-list.nix { inherit lib; }) conjoin;
  inherit (import ../range-string.nix { }) isRangeString;
  inherit (import ./expression-keys.nix { inherit lib; }) ctDirKeys ctKeysNeedingDir;
  inherit (primitives) integerTypes listOrSingleton;
  inherit (primitives.types)
    comment
    ctDirection
    ctKey
    fibFlag
    fibResult
    ipFamily
    ipsecDirection
    ipsecKey
    metaKey
    nullLiteral
    numgenMode
    osfKey
    osfTtl
    payloadBase
    prefixLength
    rtKey
    socketKey
    tunnelKey
    ;

  # The keys nft lists beside an element's value: its Stateful statement
  # (json.c set_elem_expr_json).
  elemStatementKeys = builtins.attrNames statements.statefulBodiesByTag;

  # An element's `timeout` as input: nft takes 0 as unset, so the element
  # would get the set's default.
  elemInputTimeout = integerTypes.elementInputTimeout // {
    description = "positive integer of at most ${toString (lib.last (import ../integer-ranges.nix).fields.elementInputTimeout)} seconds; nft takes 0 as unset and applies the set's default timeout";
  };

  /*
    Fixed-point recursion so bodies and the top-level `expression` type can
    reference each other. Submodule/oneOf/listOf store their children
    lazily, so this does not force-evaluate during construction.

    `readBack` picks the body of the `elem` tag. nft lists an element's
    statements wherever the element sits, in a set's or map's elements and
    in a rule's anonymous set alike, and its JSON parser ignores them
    there. So input takes the expressions whose elements use `elemBody`,
    and Read-back the ones whose elements use `elemReadBackBody`.
  */
  exprsWith =
    { readBack }:
    rec {
      # nft rejects a concatenation of fewer than two expressions
      # ("Expected concatenation", "Invalid set elem").
      concatBody = listOfMinLen 2 expression // {
        description = "list of two or more expressions";
      };

      # Anonymous set: an expression or a list of them (mappings are
      # 2-tuples).
      # nft rejects an anonymous set without elements, which would match
      # nothing.
      setBody =
        types.addCheck (types.either expression (types.listOf expression)) (body: body != [ ])
        // {
          description = "set body (a non-empty list of elements, or a named set's \"@name\")";
        };

      mapBody = submodule {
        options = {
          key = mkOption {
            type = expression;
            description = "map key expression";
          };
          data = mkOption {
            type = mapDataExpression;
            description = "map data expression";
          };
        };
      };

      prefixBody = submodule {
        options = {
          addr = mkOption {
            type = expression;
            description = "prefix address";
          };
          len = mkOption {
            type = prefixLength;
            description = "prefix length";
          };
        };
      };

      rangeBody = listOfLen 2 expression;

      # Three disjoint payload forms from parser_json.c:660-733:
      #   1. raw:           { base, offset, len }
      #   2. inner-tunnel:  { tunnel, protocol, field }
      #   3. named:         { protocol, field }
      # Discriminated by key presence so `types.oneOf` routes correctly.
      payloadRawBody = discriminatedSubmodule {
        requireKeys = [
          "base"
          "offset"
          "len"
        ];
        options = {
          base = mkOption {
            type = payloadBase;
            description = "payload base reference";
          };
          offset = mkOption {
            type = integerTypes.payloadOffset;
            description = "bit offset from base";
          };
          len = mkOption {
            type = integerTypes.payloadLength;
            description = "bit length";
          };
        };
      };

      payloadTunnelBody = discriminatedSubmodule {
        requireKeys = [
          "tunnel"
          "protocol"
          "field"
        ];
        options = {
          tunnel = mkOption {
            type = types.str;
            description = "inner tunnel protocol (e.g. \"vxlan\", \"geneve\")";
          };
          protocol = mkOption {
            type = types.str;
            description = "inner-header named protocol";
          };
          field = mkOption {
            type = types.str;
            description = "inner-header field name";
          };
        };
      };

      payloadNamedBody = discriminatedSubmodule {
        requireKeys = [
          "protocol"
          "field"
        ];
        forbidKeys = [ "tunnel" ];
        options = {
          protocol = mkOption {
            type = types.str;
            description = "named protocol (e.g. \"tcp\", \"ip\")";
          };
          field = mkOption {
            type = types.str;
            description = "field name (e.g. \"dport\", \"saddr\")";
          };
        };
      };

      payloadBody = types.oneOf [
        payloadRawBody
        payloadTunnelBody
        payloadNamedBody
      ];

      # nft's JSON parser reads `offset` only for a field of rt0
      # (json_parse_exthdr_expr), and ignores it elsewhere.
      exthdrBody = discriminatedSubmodule {
        options = {
          name = mkOption {
            type = types.str;
            description = "extension header name";
          };
          field = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "field inside header; omit for existence check";
          };
          offset = mkOption {
            type = types.nullOr integerTypes.rt0Offset;
            default = null;
            description = "number added to an rt0 field's index";
          };
        };
        invariant =
          body: (body.offset or null) == null || (body.name or null) == "rt0" && (body.field or null) != null;
        description = "exthdr body with offset only for a field of rt0";
      };

      # TCP option has two forms (parser_json.c:745-785):
      #   raw:   { base, offset, len }  — base is tcp option kind (0-255)
      #   named: { name, field? }
      tcpOptionRawBody = discriminatedSubmodule {
        requireKeys = [
          "base"
          "offset"
          "len"
        ];
        options = {
          base = mkOption {
            type = integerTypes.tcpOptionKind;
            description = "TCP option kind (0-255)";
          };
          offset = mkOption {
            type = integerTypes.tcpOptionOffset;
            description = "bit offset within the option";
          };
          len = mkOption {
            type = integerTypes.tcpOptionLength;
            description = "bit length";
          };
        };
      };

      tcpOptionNamedBody = discriminatedSubmodule {
        requireKeys = [ "name" ];
        forbidKeys = [ "base" ];
        options = {
          name = mkOption {
            type = types.str;
            description = "TCP option name";
          };
          field = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "TCP option field; omit for existence check";
          };
        };
      };

      tcpOptionBody = types.either tcpOptionRawBody tcpOptionNamedBody;

      # IP option (parser_json.c:822): { name, field? }
      ipOptionBody = submodule {
        options = {
          name = mkOption {
            type = types.str;
            description = "IP option name";
          };
          field = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "IP option field; omit for existence check";
          };
        };
      };

      sctpChunkBody = submodule {
        options = {
          name = mkOption {
            type = types.str;
            description = "SCTP chunk name";
          };
          field = mkOption {
            type = types.nullOr types.str;
            default = null;
            description = "SCTP chunk field; omit for existence check";
          };
        };
      };

      dccpOptionBody = submodule {
        options.type = mkOption {
          type = integerTypes.dccpOptionType;
          description = "DCCP option type number";
        };
      };

      metaBody = submodule {
        options.key = mkOption {
          type = metaKey;
          description = "meta key";
        };
      };

      rtBody = submodule {
        options = {
          key = mkOption {
            type = rtKey;
            description = "routing data key";
          };
          family = mkOption {
            type = types.nullOr ipFamily;
            default = null;
            description = "address family; defaults to unspecified";
          };
        };
      };

      # nft's JSON parser reads no `family` here, and its printer writes
      # none (json_parse_ct_expr, ct_expr_json), so the body has none.
      ctBody = discriminatedSubmodule {
        options = {
          key = mkOption {
            type = ctKey;
            description = "conntrack key";
          };
          dir = mkOption {
            type = types.nullOr ctDirection;
            default = null;
            description = "direction; required for the keys nft loads only with one";
          };
        };
        invariant =
          body:
          let
            key = body.key or null;
          in
          if (body.dir or null) != null then
            builtins.elem key ctDirKeys
          else
            !(builtins.elem key ctKeysNeedingDir);
        description = "ct body with dir for ${conjoin "and" ctKeysNeedingDir}, and without dir for a key other than ${conjoin "and" ctDirKeys}";
      };

      numgenBody = submodule {
        options = {
          mode = mkOption {
            type = numgenMode;
            description = "number generator mode";
          };
          mod = mkOption {
            type = integerTypes.modulus;
            description = "modulus";
          };
          offset = mkOption {
            type = types.nullOr integerTypes.generatorOffset;
            default = null;
            description = "offset added to result; defaults to 0";
          };
        };
      };

      jhashBody = submodule {
        options = {
          mod = mkOption {
            type = integerTypes.modulus;
            description = "modulus";
          };
          offset = mkOption {
            type = types.nullOr integerTypes.generatorOffset;
            default = null;
            description = "offset; defaults to 0";
          };
          expr = mkOption {
            type = expression;
            description = "expression to hash";
          };
          seed = mkOption {
            type = types.nullOr integerTypes.hashSeed;
            default = null;
            description = "hash seed; defaults to 0";
          };
        };
      };

      symhashBody = submodule {
        options = {
          mod = mkOption {
            type = integerTypes.modulus;
            description = "modulus";
          };
          offset = mkOption {
            type = types.nullOr integerTypes.generatorOffset;
            default = null;
            description = "offset; defaults to 0";
          };
        };
      };

      # nft fails a FIB lookup without `saddr` or `daddr` among its flags
      # ("fib: need either saddr or daddr").
      fibBody = discriminatedSubmodule {
        options = {
          result = mkOption {
            type = fibResult;
            description = "FIB lookup result kind";
          };
          flags = mkOption {
            type = types.nullOr (listOrSingleton fibFlag);
            default = null;
            description = "FIB lookup flags; saddr or daddr among them";
          };
        };
        invariant =
          body: builtins.any (flag: flag == "saddr" || flag == "daddr") (lib.toList (body.flags or [ ]));
        description = "fib body with saddr or daddr among its flags";
      };

      socketBody = submodule {
        options.key = mkOption {
          type = socketKey;
          description = "socket key";
        };
      };

      osfBody = submodule {
        options = {
          key = mkOption {
            type = osfKey;
            description = "OS fingerprint key";
          };
          ttl = mkOption {
            type = types.nullOr osfTtl;
            default = null;
            description = "TTL matching strategy";
          };
        };
      };

      # nft fails every IPsec key without a direction ("Invalid argument").
      ipsecBody = discriminatedSubmodule {
        options = {
          key = mkOption {
            type = ipsecKey;
            description = "IPsec key (saddr/daddr/reqid/spi)";
          };
          family = mkOption {
            type = types.nullOr ipFamily;
            default = null;
            description = "address family (required for saddr/daddr)";
          };
          dir = mkOption {
            type = types.nullOr ipsecDirection;
            default = null;
            description = "policy direction (in/out); required";
          };
          spnum = mkOption {
            type = types.nullOr integerTypes.ipsecSpnum;
            default = null;
            description = "SA index (0-255)";
          };
        };
        invariant = body: (body.dir or null) != null;
        description = "ipsec body with dir";
      };

      tunnelBody = submodule {
        options.key = mkOption {
          type = tunnelKey;
          description = "tunnel metadata key (path/id)";
        };
      };

      # The element options nft's JSON parser reads
      # (json_parse_set_elem_expr).
      elemOptions = {
        val = mkOption {
          type = expression;
          description = "element value";
        };
        timeout = mkOption {
          type = types.nullOr integerTypes.elementSeconds;
          default = null;
          description = "element timeout in seconds";
        };
        expires = mkOption {
          type = types.nullOr integerTypes.elementSeconds;
          default = null;
          description = "remaining time in seconds";
        };
        comment = mkOption {
          type = types.nullOr comment;
          default = null;
          description = "element comment";
        };
      };

      # An element as input: nft's JSON parser ignores the statements nft
      # lists beside its value, so it takes none.
      elemBody = discriminatedSubmodule {
        options = elemOptions // {
          timeout = elemOptions.timeout // {
            type = types.nullOr elemInputTimeout;
          };
        };
        forbidKeys = elemStatementKeys;
        description = "element body without ${conjoin "or" elemStatementKeys}, which nft ignores on JSON input and lists in Read-back";
      };

      # An element as Read-back lists it, with the statements nft lists as
      # keys beside `val`. The text renderer refuses them, as text would
      # load them. A `timeout` of 0 is a lifetime below a second.
      elemReadBackBody = submodule {
        options =
          elemOptions
          // lib.mapAttrs (
            tag: body:
            mkOption {
              type = types.nullOr body;
              default = null;
              description = "element ${tag} statement, as nft lists it";
            }
          ) statements.statefulBodiesByTag;
      };

      verdictTargetBody = submodule {
        options.target = mkOption {
          type = types.str;
          description = "target chain name";
        };
      };

      binaryOperationBody = listOfMinLen 2 expression;

      /*
        Map of tag → body type. Single source of truth for the private
        `taggedExpression` union (the discriminated `{ <key>: <body> }`
        shape embedded in `expression`) and the public `expressionOf`
        Restricted type helper. Adding a new tag here participates in both.
      */
      bodiesByTag = {
        # Compound/structural
        concat = concatBody;
        set = setBody;
        map = mapBody;
        prefix = prefixBody;
        range = rangeBody;
        # Header fields and packet metadata
        payload = payloadBody;
        exthdr = exthdrBody;
        "tcp option" = tcpOptionBody;
        "ip option" = ipOptionBody;
        "sctp chunk" = sctpChunkBody;
        "dccp option" = dccpOptionBody;
        meta = metaBody;
        rt = rtBody;
        ct = ctBody;
        # Generators / derived
        numgen = numgenBody;
        jhash = jhashBody;
        symhash = symhashBody;
        fib = fibBody;
        socket = socketBody;
        osf = osfBody;
        ipsec = ipsecBody;
        tunnel = tunnelBody;
        elem = if readBack then elemReadBackBody else elemBody;
        # Verdicts (valid in vmap data)
        accept = nullLiteral;
        drop = nullLiteral;
        continue = nullLiteral;
        return = nullLiteral;
        jump = verdictTargetBody;
        goto = verdictTargetBody;
        # Binary operators
        "|" = binaryOperationBody;
        "^" = binaryOperationBody;
        "&" = binaryOperationBody;
        "<<" = binaryOperationBody;
        ">>" = binaryOperationBody;
      };

      # Tagged union of everything represented as `{ <key>: <body> }`.
      taggedExpression = taggedUnion bodiesByTag;

      /*
        A string expression. nft's JSON parser reads `10.0.0.0/8` as a
        hostname and rejects it, while text loads it as a prefix, so a
        string takes no `/` unless it is a `@name` reference, whose name
        may contain one. A prefix is a prefix expression. Likewise a range
        written as a string, `1000-2000` (../range-string.nix), is a range
        expression.
      */
      expressionString =
        types.addCheck types.str (s: lib.hasPrefix "@" s || !(lib.hasInfix "/" s || isRangeString s))
        // {
          description = "string without `/` that is not a range such as `1000-2000`";
        };

      # The generated description names each branch's description, and
      # the list branch's names `expression` again, so a type error on a
      # wrong value recursed without end; this one stops there.
      expression =
        types.oneOf [
          expressionString
          types.int
          types.bool
          (types.listOf expression)
          taggedExpression
        ]
        // {
          description = "nft expression (string without `/` that is not a range such as `1000-2000`, integer, boolean, list of expressions, or tagged expression; write a prefix as { prefix = { addr; len; }; }, which dsl.expr.prefix builds, and a range as { range = [ low high ]; }, which dsl.expr.range builds)";
        };

      # The data of a map lookup or a vmap: an expression, but not a bare
      # list, which nft rejects there ("invalid mapping expression list").
      mapDataExpression =
        types.oneOf [
          expressionString
          types.int
          types.bool
          taggedExpression
        ]
        // {
          description = "map data expression (a named map's \"@name\" or an anonymous map { set = [ … ]; }, not a bare list)";
        };

      /*
        `expressionOf : [ String ] -> Type` — restrict an
        `expression`-typed field to chosen *tagged* expression tags, a
        Restricted type. Scalars (`str` / `int` / `bool`) and bare
        expression lists, which `expression` accepts as their own oneOf
        branches, are **not** part of the result; consumers that want them
        on top of the chosen tags can compose:

          types.oneOf [
            types.str
            (nftlib.types.expressionOf [ "payload" "meta" ])
          ]

        `tags` is a non-empty list of tag names from the `expression`
        union. Returns a `types.attrTag` of those tags whose description
        names them. Throws at *type construction* time on unknown tags so
        typos surface immediately rather than at module evaluation.
      */
      expressionOf = restrictedUnion {
        api = "types.expressionOf";
        noun = "expression";
        label = "tagged expression";
        inherit bodiesByTag;
      };
    };

  # The verdicts, the values a verdict map holds.
  verdictTags = [
    "accept"
    "drop"
    "continue"
    "return"
    "jump"
    "goto"
  ];

  /*
    Whether `elements`, a verdict map's, is a list of `[ key verdict ]`
    pairs. nft's JSON parser rejects any other value, such as the string
    "accept", which text loads as the verdict ("Could not parse netfilter
    verdict").
  */
  verdictPairs =
    elements:
    builtins.isList elements
    && builtins.all (
      element:
      builtins.isList element
      && builtins.length element == 2
      && builtins.isAttrs (builtins.elemAt element 1)
      && builtins.attrNames (builtins.elemAt element 1) != [ ]
      && builtins.length (builtins.attrNames (builtins.elemAt element 1)) == 1
      && builtins.elem (builtins.head (builtins.attrNames (builtins.elemAt element 1))) verdictTags
    ) elements;

  exprs = exprsWith { readBack = false; };
  readBackExprs = exprsWith { readBack = true; };
in
{
  inherit verdictPairs;
  inherit (exprs)
    bodiesByTag
    expression
    expressionOf
    mapDataExpression
    verdictTargetBody
    ;
  # Internal: the expressions Read-back lists, whose elements take
  # `elemReadBackBody`, for the Read-back statements and objects.
  readBack = {
    inherit verdictPairs;
    inherit (readBackExprs)
      bodiesByTag
      expression
      expressionOf
      mapDataExpression
      verdictTargetBody
      ;
  };
  all = removeAttrs exprs [
    "bodiesByTag"
    "elemOptions"
    "expression"
    "expressionOf"
    "expressionString"
    "mapDataExpression"
    "taggedExpression"
  ];
}
