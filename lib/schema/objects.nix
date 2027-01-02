{
  lib,
  internal,
  primitives,
  expressions,
  statements,
  readBackStatements,
}:

let
  inherit (lib) mkOption types;
  inherit (internal)
    discriminatedSubmodule
    submodule
    taggedUnion
    withInvariant
    wrap
    ;
  inherit (primitives)
    highestIntervalSize
    integerTypes
    limitFits
    limitFitsDescription
    listOrSingleton
    ;
  inherit (primitives.types)
    byteUnit
    chainPolicy
    chainType
    comment
    ctL3Protocol
    family
    flowtableHook
    hook
    ifname
    limitRateUnit
    nullLiteral
    portNumber
    setFlag
    setPolicy
    synproxyFlag
    tableFlag
    tcpUdpProtocol
    timeUnit
    tunnelErspanDirection
    tunnelType
    ;
  expr = expressions.expression;
  stmt = statements.statement;

  # Set/map datatype: string, list of strings, or { typeof = EXPRESSION; }.
  typeofBody = submodule {
    options.typeof = mkOption {
      type = expr;
      description = "extract datatype from expression";
    };
  };
  setDatatype = types.oneOf [
    types.str
    (types.listOf types.str)
    typeofBody
  ];

  # A set element is either a bare expression or a list of expressions.
  setElem = types.either expr (types.listOf expr);

  # A set element as Read-back lists it: an element there takes the
  # statements nft lists beside its value (`elemReadBackBody`).
  readBackExpr = expressions.readBack.expression;
  readBackSetElem = types.either readBackExpr (types.listOf readBackExpr);

  # ----- Identity-options fragments -----
  # Composable building blocks for the family/table/name/handle/comment fields
  # that appear (in slightly different combinations) on every object kind.
  # Composition: identityCore ⊂ inTableOptions ⊂ namedInTableOptions ⊂
  # commonObjectOptions. Specialised shapes (tableContainerOptions for tables,
  # ruleContainerOptions for rules, selectorOptions for Selectors and the set
  # an element is in) are built from the same core.

  identityCore = {
    family = mkOption {
      type = family;
      description = "table family";
    };
    handle = mkOption {
      type = types.nullOr types.ints.unsigned;
      default = null;
      description = "kernel-assigned handle (delete-by-handle only on input)";
    };
  };

  # Tables have no `table` field of their own.
  tableContainerOptions = identityCore // {
    name = mkOption {
      type = types.str;
      description = "table name";
    };
  };

  # Objects nested inside a table; no `name` of their own (rules use `chain`).
  inTableOptions = identityCore // {
    table = mkOption {
      type = types.str;
      description = "containing table";
    };
  };

  # The common case: in a table, has a name.
  namedInTableOptions = inTableOptions // {
    name = mkOption {
      type = types.str;
      description = "object name";
    };
  };

  # Rules have `chain` instead of `name`.
  ruleContainerOptions = inTableOptions // {
    chain = mkOption {
      type = types.str;
      description = "containing chain";
    };
  };

  # A Selector's fields for a kind selected by name in a table, which also
  # name the set or map an element is in: nft reads no `handle` with a
  # name.
  selectorOptions = removeAttrs namedInTableOptions [ "handle" ];

  # A ruleset command's body: `null` for every family, or one `family`.
  rulesetSelector = types.oneOf [
    nullLiteral
    (submodule {
      options.family = mkOption {
        type = family;
        description = "limit scope to this family";
      };
    })
  ];

  /*
    `deleteSelector kind scope`: the Selector of `delete` for a kind nft
    deletes by name or by handle, with the options `scope` (`family`, and
    `table` but for a table). nft's JSON parser reads the handle only
    without a name, so the Selector takes exactly one of `name` and
    `handle`. nft takes handle 0 as no handle: `delete table` with handle
    0 deletes every table of the family, so the handle is positive.
  */
  deleteSelector =
    kind: scope:
    discriminatedSubmodule {
      options = scope // {
        name = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "${kind} name, or null to select it by handle";
        };
        handle = mkOption {
          type = types.nullOr types.ints.positive;
          default = null;
          description = "${kind} handle, or null to select it by name";
        };
      };
      invariant = v: ((v.name or null) != null) != ((v.handle or null) != null);
      description = "${kind} Selector with exactly one of name and handle";
    };
  # The scope a delete Selector of a kind in a table names it in.
  inTableScope = removeAttrs inTableOptions [ "handle" ];

  # The elements to add, delete, or reset, and the set or map they're in.
  elementOptions = selectorOptions // {
    elem = mkOption {
      type = setElem;
      description = "element(s)";
    };
  };

  commentOption = {
    comment = mkOption {
      # See `comment` in lib/schema/primitives.nix for the
      # character-set / length constraints (security-critical: nft has no
      # string-escape syntax, so '"' / '\' / control chars in the rendered
      # text inject statements or corrupt the output).
      type = types.nullOr comment;
      default = null;
      description = "free-form object comment";
    };
  };

  # Used by every named object (counter/quota/limit/ct helper/ct timeout/ct
  # expectation/ct count/secmark/synproxy/tunnel).
  commonObjectOptions = namedInTableOptions // commentOption;

  # Shared by sets and maps (parser_json.c:3307-3436 — both routed to
  # json_parse_cmd_add_set, the only difference is the `map` field).
  setMapCommonOptions = namedInTableOptions // {
    type = mkOption {
      type = setDatatype;
      description = "set datatype";
    };
    policy = mkOption {
      type = types.nullOr setPolicy;
      default = null;
      description = "set policy";
    };
    flags = mkOption {
      type = types.nullOr (listOrSingleton setFlag);
      default = null;
      description = "set flags";
    };
    elem = mkOption {
      type = types.nullOr setElem;
      default = null;
      description = "initial elements";
    };
    timeout = mkOption {
      type = types.nullOr integerTypes.setTimeout;
      default = null;
      description = "element timeout in seconds";
    };
    "gc-interval" = mkOption {
      type = types.nullOr integerTypes.setGcInterval;
      default = null;
      description = "GC interval in seconds";
    };
    size = mkOption {
      type = types.nullOr integerTypes.setSize;
      default = null;
      description = "maximum number of elements";
    };
    "auto-merge" = mkOption {
      type = types.nullOr types.bool;
      default = null;
      description = "auto-merge adjacent intervals";
    };
    stmt = mkOption {
      type = types.nullOr (types.listOf statements.statefulStatement);
      default = null;
      description = ''
        stateful statements (counter/limit/quota/…) attached to elements
      '';
    };
  };

  # Whether the kernel keeps an input set's or map's `size`. A concatenated
  # key is a list of datatypes, or the typeof of a concatenation.
  intervalSizeFits =
    body:
    let
      isConcatenated = builtins.isList body.type || (body.type.typeof or null) ? concat;
    in
    (body.size or null) == null
    || body.size <= highestIntervalSize
    || !(builtins.elem "interval" (lib.toList (body.flags or [ ])))
    || isConcatenated;
  intervalSizeDescription = "size at most ${toString highestIntervalSize} for an interval key that is no concatenation";

  # A verdict map's elements map each key to a verdict.
  verdictMap = {
    invariant =
      body:
      (body.map or null) != "verdict"
      || (body.elem or null) == null
      || expressions.verdictPairs body.elem;
    description = "map body whose elements, for a verdict map, are [ key verdict ] pairs";
  };

  mapOptions = setMapCommonOptions // {
    # Override `type`'s description: same shape, slightly different intent.
    type = mkOption {
      type = setDatatype;
      description = "map key datatype";
    };
    map = mkOption {
      # parser_json.c:3365 accepts a string (either object-type name like
      # "counter" or datatype) OR a dtype expression (list/typeof).
      type = setDatatype;
      description = "map value datatype or object-type name";
    };
  };

  limitOptions = commonObjectOptions // {
    # parser_json.c:3863: rate AND per are required together.
    rate = mkOption {
      type = types.ints.positive;
      description = "rate value";
    };
    per = mkOption {
      type = timeUnit;
      description = "time unit";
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

  synproxyOptions = commonObjectOptions // {
    mss = mkOption {
      type = integerTypes.synproxyMss;
      description = "maximum segment size";
    };
    wscale = mkOption {
      type = integerTypes.synproxyWscale;
      description = "window scale";
    };
    flags = mkOption {
      type = types.nullOr (listOrSingleton synproxyFlag);
      default = null;
      description = "synproxy option flags";
    };
  };

  flowtableOptions = namedInTableOptions // {
    hook = mkOption {
      type = flowtableHook;
      description = "hook point";
    };
    prio = mkOption {
      type = integerTypes.priority;
      description = "priority";
    };
    dev = mkOption {
      # Each device is an interface name, as in chainBody.dev.
      type = types.nullOr (listOrSingleton ifname);
      default = null;
      description = "bound interface(s)";
    };
  };

  # A ct timeout's options, its policy's seconds of the type `seconds`.
  ctTimeoutOptions =
    seconds:
    commonObjectOptions
    // {
      protocol = mkOption {
        type = types.nullOr tcpUdpProtocol;
        default = null;
        description = "layer-4 protocol (tcp/udp)";
      };
      l3proto = mkOption {
        type = types.nullOr ctL3Protocol;
        default = null;
        description = "layer-3 protocol";
      };
      policy = mkOption {
        type = types.nullOr (types.attrsOf seconds);
        default = null;
        description = ''
          connection-state → timeout-seconds (e.g. { established = 300; })
        '';
      };
    };

  ruleOptions =
    ruleContainerOptions
    // {
      expr = mkOption {
        type = types.listOf stmt;
        description = "rule body — list of statements";
      };
      index = mkOption {
        type = types.nullOr types.ints.unsigned;
        default = null;
        description = "rule index";
      };
    }
    // commentOption;

  /*
    nft reads a `handle` only in Read-back, in a Selector, and in `insert`
    and `replace` rule; it ignores one on `add`, `create`, and `rename`
    (ADR 0009). `inputBody kind args` is the body of such a command, as
    `discriminatedSubmodule args` without the `handle` that `args.options`
    declares. A value with a handle fails, and the error's description
    points to Read-back.
  */
  inputBody =
    kind: args:
    discriminatedSubmodule (
      args
      // {
        options = removeAttrs args.options [ "handle" ];
        forbidKeys = [ "handle" ];
        description =
          if args ? description then
            "${args.description}, and without a handle, ${handleRejection}"
          else
            "${kind} body without a handle, ${handleRejection}";
      }
    );
  handleRejection = "which nft ignores on add, create, and rename; a handle appears in Read-back, where nft lists it";

  /*
    `listedBody description body`: the input body `body` as Read-back
    lists it, with the handle nft assigned. A value fails as `body` fails
    without its handle, and `description`, if not null, names the check.
  */
  listedBody =
    description: body:
    let
      check = v: builtins.isAttrs v && body.check (removeAttrs v [ "handle" ]);
      withCheck =
        submodule:
        types.addCheck submodule check
        // {
          substSubModules = modules: withCheck (submodule.substSubModules modules);
        }
        // lib.optionalAttrs (description != null) { inherit description; };
    in
    withInvariant (if description != null then description else body.description)
      (body.invariant or null)
      (
        withCheck (
          types.submoduleWith {
            shorthandOnlyDefinesConfig = true;
            modules = body.getSubModules ++ [ { options = { inherit (identityCore) handle; }; } ];
          }
        )
      );

  chainPlacementDescription = "chain body with type, hook and prio all set (a base chain) or all unset, and dev and policy only on a base chain";

  bodies = rec {
    tableBody = inputBody "table" {
      options =
        tableContainerOptions
        // {
          flags = mkOption {
            type = types.nullOr (listOrSingleton tableFlag);
            default = null;
            description = "table flags";
          };
        }
        // commentOption;
    };

    /*
      nft's chain parser reads `type`, `hook` and `prio` as one optional
      group: a chain missing any of them loads as a regular chain whose
      rules never see packets. So a chain sets all three (a base chain) or
      none, which is stricter than the parser: a Known difference (ADR
      0010). The parser reads `dev` and `policy` only in that group, so
      JSON loads a regular chain without them, while text fails; they
      take a base chain too.
    */
    chainBody = inputBody "chain" {
      invariant =
        body:
        let
          setFields = builtins.filter (field: (body.${field} or null) != null);
          setPlacementFields = setFields [
            "type"
            "hook"
            "prio"
          ];
        in
        builtins.length setPlacementFields == 3
        || (
          setPlacementFields == [ ]
          &&
            setFields [
              "dev"
              "policy"
            ] == [ ]
        );
      description = chainPlacementDescription;
      options =
        namedInTableOptions
        // {
          type = mkOption {
            type = types.nullOr chainType;
            default = null;
            description = "base chain type (with hook and prio)";
          };
          hook = mkOption {
            type = types.nullOr hook;
            default = null;
            description = "hook point (with type and prio)";
          };
          prio = mkOption {
            type = types.nullOr integerTypes.priority;
            default = null;
            description = "priority (with type and hook)";
          };
          dev = mkOption {
            # parser_json.c:3143 → json_parse_devs accepts string | [string].
            # Each device is an interface name (lib/nft-safe-ifname.nix).
            type = types.nullOr (listOrSingleton ifname);
            default = null;
            description = "bound interface(s) for netdev-family base chains";
          };
          policy = mkOption {
            type = types.nullOr chainPolicy;
            default = null;
            description = "default policy for base chains";
          };
        }
        // commentOption;
    };

    # `rename chain` (parser_json.c, json_parse_cmd_rename) reads only
    # these four fields, and requires each.
    renameChainBody = inputBody "rename chain" {
      options = namedInTableOptions // {
        newname = mkOption {
          type = types.str;
          description = "new chain name";
        };
      };
    };

    # A listed rule, with the `handle` nft assigned, whose elements take
    # no statements; `readBackObject` lists a rule's elements with theirs.
    /*
      `insert rule` puts the rule before the rule with `handle`, at `index`,
      or, with neither, first in the chain. nft reads the handle and
      ignores an index beside it, and takes handle 0 as none, inserting
      the rule first, so a body takes at most one of them, and a positive
      handle.
    */
    insertRuleBody = discriminatedSubmodule {
      options = ruleOptions // {
        handle = mkOption {
          type = types.nullOr types.ints.positive;
          default = null;
          description = "handle of the rule to insert before";
        };
      };
      invariant = body: (body.handle or null) == null || (body.index or null) == null;
      description = "insert rule body with at most one of handle and index";
    };

    # `add rule` takes no handle: nft 1.1.6's JSON parser ignores one and
    # appends the rule, while 1.1.7 and text read it as a position (a Known
    # difference, ADR 0010). `index` places the rule.
    addRuleBody = inputBody "rule" {
      options = ruleOptions;
    };

    /*
      `replace rule` (parser_json.c, json_parse_cmd_replace) needs the
      handle of the rule it replaces, and takes handle 0 as missing
      ("Handle is required when replacing a rule."). It replaces the rule
      in place and ignores an index, so the body takes none.
    */
    replaceRuleBody = submodule {
      options = removeAttrs ruleOptions [ "index" ] // {
        handle = mkOption {
          type = types.ints.positive;
          description = "handle of the rule to replace";
        };
      };
    };

    setBody = inputBody "set" {
      invariant = intervalSizeFits;
      description = "set body with a ${intervalSizeDescription}";
      options = setMapCommonOptions;
    };

    mapBody = inputBody "map" {
      invariant = body: verdictMap.invariant body && intervalSizeFits body;
      description = "${verdictMap.description}, with a ${intervalSizeDescription}";
      options = mapOptions;
    };

    elementBody = submodule {
      options = elementOptions;
    };

    # `add` and `create` require `hook` and `prio` (parser_json.c,
    # json_parse_cmd_add_flowtable).
    flowtableBody = inputBody "flowtable" {
      options = flowtableOptions;
    };

    /*
      Selectors: the bodies of delete, destroy, list, flush, and reset,
      which pick one existing object (ADR 0009). Each accepts only the
      fields nft's JSON parser reads for the verb and kind, checked against
      parser_json.c in nftables 1.1.6 and 1.1.7, which agree:

      - table (json_parse_cmd_add_table): `family`, then `name`. delete
        reads `handle` only without a name, and fails without either
        ("Either name or handle required"); destroy, list, and flush
        require the name ("Object item not found: name"), and read
        `comment` and `flags` but use neither.
      - chain (json_parse_cmd_add_chain): `family`, `table`, and `name`,
        with `handle` as for a table. destroy reads a base chain's `type`,
        `hook`, `prio`, `dev`, and `policy`, and nft deletes the chain
        without them.
      - set, map, and meter (json_parse_cmd_add_set): `family`, `table`,
        and `name`, with `handle` as for a table. Every verb returns before
        the datatypes, flags, `elem`, or `stmt`, so `delete set` with
        `elem` deletes the whole set (a Known difference, ADR 0010).
      - flowtable (json_parse_cmd_add_flowtable): `family`, `table`, and
        `name`, with `handle` as for a table; `hook`, `prio`, and `dev`
        are unread.
      - counter, quota, ct helper, limit, secmark, and synproxy
        (json_parse_cmd_add_object): `family`, `table`, and `name`, with
        `handle` as for a table but a ct helper's, which delete never
        reads. reset of a counter or quota reads the counts but resets
        the object whatever they say.
      - element (json_parse_cmd_add_element): `family`, `table`, `name`,
        and `elem`, all required on every verb.
      - rule (json_parse_cmd_add_rule, json_parse_cmd_reset_rule):
        `family`, `table`, `chain`, and `handle`, all required. nft takes
        handle 0 as no handle, and the kernel then deletes every rule in
        the chain, so the handle is positive. destroy requires an `expr`
        key whose value it ignores, which the renderers fill
        (../prepare-ruleset.nix).
      - ruleset (json_parse_cmd_list_multiple): an optional `family`.

      With a name, nft never reads `handle`, so no Selector takes both.
      delete of a table, chain, set, map, flowtable, counter, quota,
      limit, secmark, or synproxy takes exactly one of `name` and
      `handle`, a `delete<Kind>Body` (`deleteSelector`); the other
      Selectors name the object, but a rule's, which has no name and is
      selected by handle.
    */
    selectTableBody = submodule {
      options = removeAttrs tableContainerOptions [ "handle" ];
    };
    selectChainBody = submodule {
      options = selectorOptions;
    };
    selectSetBody = submodule {
      options = selectorOptions;
    };
    selectMapBody = submodule {
      options = selectorOptions;
    };
    selectMeterBody = submodule {
      options = selectorOptions;
    };
    selectFlowtableBody = submodule {
      options = selectorOptions;
    };
    selectCounterBody = submodule {
      options = selectorOptions;
    };
    selectQuotaBody = submodule {
      options = selectorOptions;
    };
    selectCtHelperBody = submodule {
      options = selectorOptions;
    };
    selectLimitBody = submodule {
      options = selectorOptions;
    };
    selectSecmarkBody = submodule {
      options = selectorOptions;
    };
    selectSynproxyBody = submodule {
      options = selectorOptions;
    };
    selectElementBody = submodule {
      options = elementOptions;
    };
    deleteTableBody = deleteSelector "table" { inherit (identityCore) family; };
    deleteChainBody = deleteSelector "chain" inTableScope;
    deleteSetBody = deleteSelector "set" inTableScope;
    deleteMapBody = deleteSelector "map" inTableScope;
    deleteFlowtableBody = deleteSelector "flowtable" inTableScope;
    deleteCounterBody = deleteSelector "counter" inTableScope;
    deleteQuotaBody = deleteSelector "quota" inTableScope;
    deleteLimitBody = deleteSelector "limit" inTableScope;
    deleteSecmarkBody = deleteSelector "secmark" inTableScope;
    deleteSynproxyBody = deleteSelector "synproxy" inTableScope;
    selectRuleBody = submodule {
      options = removeAttrs ruleContainerOptions [ "handle" ] // {
        handle = mkOption {
          type = types.ints.positive;
          description = "handle of the selected rule";
        };
      };
    };

    counterBody = inputBody "counter" {
      options = commonObjectOptions // {
        packets = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "packet counter value";
        };
        bytes = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "byte counter value";
        };
      };
    };

    quotaBody = inputBody "quota" {
      options = commonObjectOptions // {
        # parser_json.c:3761: bytes is `json_unpack` (optional, defaults to 0).
        bytes = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "quota threshold in bytes";
        };
        used = mkOption {
          type = types.nullOr types.ints.unsigned;
          default = null;
          description = "bytes used so far";
        };
        inv = mkOption {
          type = types.nullOr types.bool;
          default = null;
          description = "invert match semantics";
        };
      };
    };

    # Named connection-count limit (nftables 1.1.7+, NFT_OBJECT_CONNLIMIT).
    # parser_json.c json_parse_cmd_add_object: `val` is required, `inv`
    # optional.
    ctCountBody = inputBody "ct count" {
      options = commonObjectOptions // {
        val = mkOption {
          type = integerTypes.ctCount;
          description = "connection count threshold";
        };
        inv = mkOption {
          type = types.nullOr types.bool;
          default = null;
          description = "match above the threshold instead of up to it";
        };
      };
    };

    ctHelperBody = inputBody "ct helper" {
      # All fields optional per parser_json.c:3782-3809 (all json_unpack,
      # no _err).
      options = commonObjectOptions // {
        type = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "helper type (e.g. ftp, tftp)";
        };
        protocol = mkOption {
          type = types.nullOr tcpUdpProtocol;
          default = null;
          description = "layer-4 protocol (tcp/udp)";
        };
        l3proto = mkOption {
          type = types.nullOr ctL3Protocol;
          default = null;
          description = "layer-3 protocol";
        };
      };
    };

    limitBody = inputBody "limit" {
      invariant = limitFits;
      description = "limit body ${limitFitsDescription}";
      options = limitOptions;
    };

    # ct timeout object: parser_json.c:3811-3833 — all fields optional on
    # the JSON path.
    ctTimeoutBody = inputBody "ct timeout" {
      options = ctTimeoutOptions integerTypes.ctTimeoutSeconds;
    };

    # ct expectation object: parser_json.c:3835-3860 — all fields optional
    # on the JSON path.
    ctExpectationBody = inputBody "ct expectation" {
      options = commonObjectOptions // {
        l3proto = mkOption {
          type = types.nullOr ctL3Protocol;
          default = null;
          # Recent kernels refuse `inet`, and an omitted l3proto in an inet
          # table, with "Address family not supported by protocol".
          description = "layer-3 protocol";
        };
        protocol = mkOption {
          type = types.nullOr tcpUdpProtocol;
          default = null;
          description = "layer-4 protocol (tcp/udp)";
        };
        dport = mkOption {
          type = types.nullOr portNumber;
          default = null;
          description = "destination port of expected connection";
        };
        timeout = mkOption {
          type = types.nullOr integerTypes.ctExpectationTimeout;
          default = null;
          description = "expectation lifetime in milliseconds";
        };
        size = mkOption {
          type = types.nullOr integerTypes.ctExpectationSize;
          default = null;
          description = "maximum concurrent expectations";
        };
      };
    };

    metainfoBody = submodule {
      options = {
        version = mkOption {
          type = types.str;
          description = "library version";
        };
        release_name = mkOption {
          type = types.str;
          description = "release name";
        };
        json_schema_version = mkOption {
          type = types.ints.unsigned;
          description = "schema version integer";
        };
      };
    };

    secmarkBody = inputBody "secmark" {
      options = commonObjectOptions // {
        # parser_json.c:3769: context is json_unpack (optional).
        context = mkOption {
          type = types.nullOr types.str;
          default = null;
          description = "SELinux security context (max 256 chars)";
        };
      };
    };

    synproxyBody = inputBody "synproxy" {
      options = synproxyOptions;
    };

    # --- Tunnel encapsulation variants, the shapes of a tunnel's `tunnel` ---
    # VXLAN: { gbp: <uint> }
    tunnelVxlanBody = discriminatedSubmodule {
      requireKeys = [ "gbp" ];
      forbidKeys = [ "version" ];
      options.gbp = mkOption {
        type = integerTypes.vxlanGbp;
        description = "VXLAN group-based policy ID";
      };
    };

    # ERSPAN v1: { version: 1, index: <uint> }
    tunnelErspanV1Body = discriminatedSubmodule {
      extraCheck = v: (v.version or null) == 1;
      options = {
        version = mkOption {
          type = types.enum [ 1 ];
          description = "ERSPAN version (1)";
        };
        index = mkOption {
          type = integerTypes.erspanIndex;
          description = "ERSPAN index";
        };
      };
    };

    # ERSPAN v2: { version: 2, dir: "ingress"|"egress", hwid: <uint> }
    tunnelErspanV2Body = discriminatedSubmodule {
      extraCheck = v: (v.version or null) == 2;
      options = {
        version = mkOption {
          type = types.enum [ 2 ];
          description = "ERSPAN version (2)";
        };
        dir = mkOption {
          type = tunnelErspanDirection;
          description = "capture direction";
        };
        hwid = mkOption {
          type = integerTypes.erspanHardwareId;
          description = "hardware ID";
        };
      };
    };

    # GENEVE: [ { class, opt-type, data }, … ]
    tunnelGeneveOptionBody = submodule {
      options = {
        class = mkOption {
          type = integerTypes.geneveClass;
          description = "Geneve option class";
        };
        "opt-type" = mkOption {
          type = integerTypes.geneveOptionType;
          description = "Geneve option type";
        };
        data = mkOption {
          type = types.str;
          description = "Geneve option data (hex string)";
        };
      };
    };

    tunnelEncapsulationBody = types.oneOf [
      tunnelVxlanBody
      tunnelErspanV1Body
      tunnelErspanV2Body
      (types.listOf tunnelGeneveOptionBody)
    ];

    tunnelBody = submodule {
      options = commonObjectOptions // {
        id = mkOption {
          type = types.nullOr integerTypes.tunnelId;
          default = null;
          description = "tunnel id";
        };
        "src-ipv4" = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "IPv4 source address";
        };
        "src-ipv6" = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "IPv6 source address";
        };
        "dst-ipv4" = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "IPv4 destination address";
        };
        "dst-ipv6" = mkOption {
          type = types.nullOr expr;
          default = null;
          description = "IPv6 destination address";
        };
        sport = mkOption {
          type = types.nullOr portNumber;
          default = null;
          description = "source port";
        };
        dport = mkOption {
          type = types.nullOr portNumber;
          default = null;
          description = "destination port";
        };
        ttl = mkOption {
          type = types.nullOr integerTypes.tunnelTtl;
          default = null;
          description = "IP TTL";
        };
        tos = mkOption {
          type = types.nullOr integerTypes.tunnelTos;
          default = null;
          description = "IP TOS";
        };
        type = mkOption {
          type = types.nullOr tunnelType;
          default = null;
          description = "tunnel encapsulation (vxlan/erspan/geneve)";
        };
        tunnel = mkOption {
          type = types.nullOr tunnelEncapsulationBody;
          default = null;
          description = ''
            encapsulation-specific nested parameters (shape depends on `type`)
          '';
        };
      };
    };

    # The Selector of `flush ruleset` and `list ruleset`: `null` for every
    # family, or `{ family = "ip"; }` for one.
    selectRulesetBody = rulesetSelector;

    # Meter object body: meters are anonymous sets internally
    # (parser_json.c routes meter to json_parse_cmd_add_set), so the
    # only fields meaningful for a `flush meter` / `list meter` command
    # are family + table + name (+ handle on listed output).
    meterBody = submodule {
      options = namedInTableOptions;
    };
  };

  addObjectBodies = {
    table = bodies.tableBody;
    chain = bodies.chainBody;
    rule = bodies.addRuleBody;
    set = bodies.setBody;
    map = bodies.mapBody;
    element = bodies.elementBody;
    flowtable = bodies.flowtableBody;
    counter = bodies.counterBody;
    quota = bodies.quotaBody;
    "ct helper" = bodies.ctHelperBody;
    limit = bodies.limitBody;
    "ct timeout" = bodies.ctTimeoutBody;
    "ct expectation" = bodies.ctExpectationBody;
    "ct count" = bodies.ctCountBody;
    secmark = bodies.secmarkBody;
    synproxy = bodies.synproxyBody;
  };

  addObject = taggedUnion addObjectBodies;

  # Each add-object kind but a rule as Read-back lists it, with the handle
  # nft assigned, but with input elements, which the selecting verbs take;
  # an element has no handle. `readBackObjectBodies` gives the kinds that
  # hold elements, a rule among them, their Read-back statements.
  listedObjectBodies =
    lib.mapAttrs (_: listedBody null) (
      removeAttrs addObjectBodies [
        "chain"
        "element"
        "rule"
      ]
    )
    // {
      chain = listedBody chainPlacementDescription addObjectBodies.chain;
      # A kernel with fewer than 1000 ticks a second keeps, and lists,
      # more seconds than input takes.
      "ct timeout" = listedBody null (
        inputBody "ct timeout" { options = ctTimeoutOptions integerTypes.ctTimeoutListedSeconds; }
      );
      inherit (addObjectBodies) element;
    };

  /*
    The Selector of each kind a selecting verb takes, by tag, and of each
    kind `delete` selects by name or by handle. `selecting kinds` gives
    each kind in the list `kinds` its Selector. The DSL's selecting
    namespaces read the same maps.
  */
  selectBodiesByTag = {
    table = bodies.selectTableBody;
    chain = bodies.selectChainBody;
    rule = bodies.selectRuleBody;
    set = bodies.selectSetBody;
    map = bodies.selectMapBody;
    meter = bodies.selectMeterBody;
    element = bodies.selectElementBody;
    flowtable = bodies.selectFlowtableBody;
    counter = bodies.selectCounterBody;
    quota = bodies.selectQuotaBody;
    "ct helper" = bodies.selectCtHelperBody;
    limit = bodies.selectLimitBody;
    secmark = bodies.selectSecmarkBody;
    synproxy = bodies.selectSynproxyBody;
  };
  deleteBodiesByTag = {
    table = bodies.deleteTableBody;
    chain = bodies.deleteChainBody;
    set = bodies.deleteSetBody;
    map = bodies.deleteMapBody;
    flowtable = bodies.deleteFlowtableBody;
    counter = bodies.deleteCounterBody;
    quota = bodies.deleteQuotaBody;
    limit = bodies.deleteLimitBody;
    secmark = bodies.deleteSecmarkBody;
    synproxy = bodies.deleteSynproxyBody;
  };
  selecting = kinds: lib.genAttrs kinds (kind: selectBodiesByTag.${kind});

  # `create` accepts every add-object kind except `rule`. nftables rejects
  # `create rule` explicitly; keeping a separate union prevents raw typed
  # commands from accepting a shape that the DSL already omits.
  createObject = taggedUnion (removeAttrs addObjectBodies [ "rule" ]);

  /*
    Kinds whose delete, destroy, or list nft mishandles, so these command
    unions reject them as Known differences (ADR 0010). For delete, list,
    and destroy, the JSON object-command path passes the kernel object
    number as nft's command object type: a ct expectation (9) becomes a
    table, so delete and destroy delete the table and list lists it, and a
    ct timeout (7) becomes a chain, so delete fails and list aborts. nft
    1.1.7 aborts on delete and destroy of a ct count (1.1.6 has no ct count
    object).

    `destroy` takes the Selector of each kind, and `delete` the same but
    for a kind nft deletes by name or by handle, whose Selector takes
    either (`deleteSelector`).
  */
  destroyObjectBodies = selecting (
    lib.subtractLists [
      "ct count"
      "ct expectation"
      "ct timeout"
    ] (builtins.attrNames addObjectBodies)
  );
  destroyObject = taggedUnion destroyObjectBodies;
  deleteObject = taggedUnion (destroyObjectBodies // deleteBodiesByTag);

  /*
    The listed bodies of the kinds that hold elements, as Read-back lists
    them: their elements, in a set's or map's `elem` or in a rule's
    anonymous sets, take the statements nft lists beside each value, which
    its JSON parser ignores on input.
  */
  readBackHolderBodies =
    let
      # A listed set's or map's options: its elements take the statements
      # nft lists beside each value, it takes the `comment` nft lists, and
      # nftables 1.1.7 lists `count`, the number of elements, beside a
      # `size`. nft's JSON parser reads none of them on input.
      listedSetOptions =
        options:
        options
        // commentOption
        // {
          elem = options.elem // {
            type = types.nullOr readBackSetElem;
          };
          count = mkOption {
            type = types.nullOr types.ints.unsigned;
            default = null;
            description = "number of elements, which nft lists beside size";
          };
        };
    in
    {
      set = listedBody null (
        inputBody "set" {
          options = listedSetOptions setMapCommonOptions;
        }
      );
      map = listedBody null (
        inputBody "map" {
          inherit (verdictMap) invariant description;
          options = listedSetOptions mapOptions;
        }
      );
      element = submodule {
        options = selectorOptions // {
          elem = mkOption {
            type = readBackSetElem;
            description = "element(s)";
          };
        };
      };
      rule = submodule {
        options = ruleOptions // {
          expr = ruleOptions.expr // {
            type = types.listOf readBackStatements.statement;
          };
        };
      };
    };

  /*
    A bare listed object, the shape `nft -j list` emits: every add-object
    kind plus `metainfo`, `meter`, and `tunnel`. A listed rule keeps its
    `handle`, which nft's JSON parser ignores. A tunnel is Read-back only:
    nft's JSON parser writes its `dport` into `sport` and leaves a missing
    port, `ttl`, or `tos` uninitialised, and nft crashes on delete, destroy,
    and list of one, so no command union accepts it (Known differences,
    ADR 0010).
  */
  readBackObjectBodies =
    listedObjectBodies
    // readBackHolderBodies
    // {
      metainfo = bodies.metainfoBody;
      meter = bodies.meterBody;
      tunnel = bodies.tunnelBody;
    };

  readBackObject = taggedUnion readBackObjectBodies;

  # The tags of a bare listed object, for the renderers' entry check.
  readBackTags = builtins.attrNames readBackObjectBodies;

  /*
    The `list` command (parser_json.c, json_parse_cmd_list): the listed
    kinds (`meter` is singular; the plural list forms are not modelled, see
    docs/spec-coverage.md) minus the mishandled ct timeout, ct
    expectation (see `deleteObject`), and tunnel (see `readBackObjectBodies`).
    nft has no singular `list` of a ct count, element, flowtable, metainfo,
    rule, or synproxy ("Unknown object passed to list command"), so the
    union omits them too (ADR 0009). `ruleset` lists every table, or a
    family's.
  */
  listObject = taggedUnion (
    selecting (
      lib.subtractLists [
        "ct count"
        "ct expectation"
        "ct timeout"
        "element"
        "flowtable"
        "metainfo"
        "rule"
        "synproxy"
        "tunnel"
      ] (builtins.attrNames readBackObjectBodies)
    )
    // {
      ruleset = bodies.selectRulesetBody;
    }
  );

  # parser_json.c:4297-4304 (json_parse_cmd_flush dispatch table):
  # table, chain, set, map, meter, ruleset. `flowtable` is intentionally
  # absent — the parser rejects `flush flowtable` ("Unknown object passed
  # to flush command.").
  flushObject = taggedUnion (
    selecting [
      "table"
      "chain"
      "set"
      "map"
      "meter"
    ]
    // {
      ruleset = bodies.selectRulesetBody;
    }
  );

  # `insert` takes only a rule.
  insertObject = wrap "rule" bodies.insertRuleBody;

  # `replace` takes only a rule, and requires its `handle`.
  replaceObject = wrap "rule" bodies.replaceRuleBody;

  # `rename` takes only a chain, and requires its `newname`.
  renameObject = wrap "chain" bodies.renameChainBody;

  resetObject = taggedUnion (selecting [
    "counter"
    "quota"
    "rule"
    "set"
    "map"
    "element"
  ]);
in
{
  all = bodies;
  inherit
    addObject
    createObject
    deleteBodiesByTag
    deleteObject
    destroyObject
    flushObject
    insertObject
    listObject
    readBackObject
    readBackTags
    renameObject
    replaceObject
    resetObject
    selectBodiesByTag
    ;
}
