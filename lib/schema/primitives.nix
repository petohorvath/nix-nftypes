{
  lib,
  nftSafeIfname,
  nftSafeLogPrefix,
  nftSafeString,
}:

let
  inherit (lib) mkOptionType types;
  inherit (import ./expression-keys.nix { inherit lib; }) keysByTag;

  nullLiteral = mkOptionType {
    name = "null";
    description = "null literal";
    descriptionClass = "noun";
    check = x: x == null;
    merge = lib.mergeEqualOption;
  };

  integerRanges = import ../integer-ranges.nix;

  # One `types.ints.between` per field of ../integer-ranges.nix.
  integerTypes = lib.mapAttrs (
    _: range: types.ints.between (builtins.head range) (lib.last range)
  ) integerRanges.fields;
  portNumber = integerTypes.port;
  inherit (integerTypes) prefixLength;

  # Whether `amount` in `unit` (bytes if null) fits `bits` (`uint32` or
  # `uint64`) once nft has multiplied it out. An unset amount fits.
  amountFits =
    bits: unit: amount:
    amount == null
    || amount <= integerRanges.highestAmounts.${bits}.${if unit == null then "bytes" else unit};

  # Whether an inline limit's or a limit object's byte rate and burst fit.
  # nft multiplies neither on a packet rate, whose burst unit it ignores.
  limitFits =
    body:
    let
      rateUnit = body.rate_unit or null;
    in
    rateUnit == null
    || rateUnit == "packets"
    || (
      amountFits "uint64" rateUnit (body.rate or null)
      && amountFits "uint32" (body.burst_unit or null) (body.burst or null)
    );
  limitFitsDescription = "whose rate fits a 64-bit and whose burst a 32-bit byte count";

  # A comment: a free-form string safe for rendering into nft's
  # quoted-string syntax (`comment "…"`; a log prefix has its own
  # `logPrefix`). The safe-character set lives in lib/nft-safe-string.nix;
  # the text renderer's defense-in-depth `assertSafeString` asserts the
  # same predicate, so neither path can drift. 128-byte length cap matches
  # kernel NFTNL_UDATA_COMMENT_MAXLEN.
  comment = mkOptionType {
    name = "comment";
    description = "nft-safe quoted string (no '\"', '\\', or control characters; ≤128 bytes)";
    descriptionClass = "noun";
    check = s: builtins.isString s && nftSafeString.isSafe s && builtins.stringLength s <= 128;
    merge = lib.mergeEqualOption;
  };

  # A log prefix nft loads as written: 1 to 127 bytes, no `$` (nft's text
  # expands `$name` there), and the quoted-string rules. See
  # lib/nft-safe-log-prefix.nix; the text renderer's `quoteLogPrefix`
  # checks the same predicate.
  logPrefix = mkOptionType {
    name = "logPrefix";
    description = "nft log prefix (1-127 bytes; no '$' '\"' '\\' or control characters)";
    descriptionClass = "noun";
    check = nftSafeLogPrefix.isSafe;
    merge = lib.mergeEqualOption;
  };

  # Interface name the kernel accepts (`dev_valid_name`) and text can
  # quote. See lib/nft-safe-ifname.nix for the rules; the text renderer's
  # `quoteIfname` checks the same predicate.
  ifname = mkOptionType {
    name = "ifname";
    description = "interface name (1-15 bytes; no '/' ':' whitespace (byte 0xA0 included) '\"' '\\' or control chars; not '.' or '..')";
    descriptionClass = "noun";
    check = nftSafeIfname.isSafe;
    merge = lib.mergeEqualOption;
  };

  # A named set, map or flowtable reference in a statement: `@` and a
  # name. nft's JSON parser rejects it without the `@` ("Illegal set
  # reference"), and the text renderer prints it as stored.
  namedReference = mkOptionType {
    name = "namedReference";
    description = "named reference (\"@\" followed by a name)";
    descriptionClass = "noun";
    check = s: builtins.isString s && lib.hasPrefix "@" s && builtins.stringLength s > 1;
    merge = lib.mergeEqualOption;
  };

  /*
    src/statement.c data_unit[], the units nft lists a byte amount in;
    its text grammar takes no other (data_unit_parse), and its JSON parser
    reads any other as bytes (rate_to_bytes). Bound outside `enumValues`
    so `limitRateUnit` can extend it.
  */
  byteUnit = [
    "bytes"
    "kbytes"
    "mbytes"
  ];

  /*
    Source-of-truth value lists for every primitive enum. Consumed
    twice: by the `types.enum` calls below (producing `types.<name>`)
    and re-exported under `nftlib.enums` via `default.nix`. A
    single binding prevents the two surfaces drifting. The enum
    extraction suite compares the table-backed lists with the patched
    nftables source.
  */
  enumValues = {
    inherit byteUnit;

    # The keys of the expressions whose keys carry facts
    # (./expression-keys.nix).
    ctKey = keysByTag.ct;
    fibResult = keysByTag.fib;
    metaKey = keysByTag.meta;
    osfKey = keysByTag.osf;

    # A limit's `rate_unit`: `packets`, which json_parse_limit_stmt tests
    # for before reading the rate as bytes, or a byte unit.
    limitRateUnit = [ "packets" ] ++ byteUnit;

    family = [
      "ip"
      "ip6"
      "inet"
      "arp"
      "bridge"
      "netdev"
    ];

    hook = [
      "prerouting"
      "input"
      "forward"
      "output"
      "postrouting"
      "ingress"
      "egress"
    ];

    # A flowtable's hook: nft evaluates it as a netdev hook and accepts only
    # ingress (flowtable_evaluate, "invalid hook").
    flowtableHook = [ "ingress" ];

    chainPolicy = [
      "accept"
      "drop"
    ];

    chainType = [
      "filter"
      "nat"
      "route"
    ];

    matchOperator = [
      "=="
      "!="
      "<"
      ">"
      "<="
      ">="
      "in"
    ];

    tableFlag = [
      "dormant"
      "owner"
      "persist"
    ];

    setFlag = [
      "constant"
      "interval"
      "timeout"
      "dynamic"
    ];

    setPolicy = [
      "performance"
      "memory"
    ];

    logLevel = [
      "emerg"
      "alert"
      "crit"
      "err"
      "warn"
      "notice"
      "info"
      "debug"
      "audit"
    ];

    logFlag = [
      "tcp sequence"
      "tcp options"
      "ip options"
      "skuid"
      "ether"
      "all"
    ];

    natFlag = [
      "random"
      "fully-random"
      "persistent"
      "netmap"
    ];

    # NAT statement `type_flags` (parser_json.c:2274-2283).
    natTypeFlag = [
      "interval"
      "prefix"
      "concat"
    ];

    synproxyFlag = [
      "timestamp"
      "sack-perm"
    ];

    flowOperator = [ "add" ];

    ipsecDirection = [
      "in"
      "out"
    ];

    ipsecKey = [
      "saddr"
      "daddr"
      "reqid"
      "spi"
    ];

    tunnelKey = [
      "path"
      "id"
    ];

    # Tunnel encapsulation kind for the tunnel named object's `type` field.
    tunnelType = [
      "vxlan"
      "erspan"
      "geneve"
    ];

    # The capture direction (`dir`) of an ERSPAN version 2 tunnel.
    tunnelErspanDirection = [
      "ingress"
      "egress"
    ];

    queueFlag = [
      "bypass"
      "fanout"
    ];

    rejectType = [
      "tcp reset"
      "icmpx"
      "icmp"
      "icmpv6"
    ];

    # parser_json.c:2494-2502 accepts add/update/delete.
    setOperator = [
      "add"
      "update"
      "delete"
    ];

    # parser_json.c:993-997 rt_key_tbl[]: classid (NFT_RT_CLASSID), nexthop
    # (NFT_RT_NEXTHOP4, swapped to NEXTHOP6 when family=ip6), mtu
    # (NFT_RT_TCPMSS), ipsec (NFT_RT_XFRM — boolean: skb->dst->xfrm != NULL).
    rtKey = [
      "classid"
      "nexthop"
      "mtu"
      "ipsec"
    ];

    # `ip`/`ip6` family enum, used wherever the parser restricts a `family`
    # field to IPv4/IPv6 (rt expression, ipsec/xfrm expression, ct
    # expression's l3-specific keys, NAT statement).
    ipFamily = [
      "ip"
      "ip6"
    ];

    # `l3proto` of the ct helper, timeout and expectation objects. nft
    # lists an object in an inet table with `inet` when none was given,
    # and accepts it on input (parser_json.c parse_family).
    ctL3Protocol = [
      "ip"
      "ip6"
      "inet"
    ];

    ctDirection = [
      "original"
      "reply"
    ];

    numgenMode = [
      "inc"
      "random"
    ];

    fibFlag = [
      "saddr"
      "daddr"
      "mark"
      "iif"
      "oif"
    ];

    payloadBase = [
      "ll"
      "nh"
      "th"
      "ih"
    ];

    osfTtl = [
      "loose"
      "skip"
    ];

    socketKey = [
      "transparent"
      "mark"
      "wildcard"
    ];

    # parser_json.c uses identical tcp/udp branching for ct helper
    # (parser_json.c:3795-3802), ct timeout (parser_json.c:3815-3823), and ct
    # expectation (parser_json.c:3844-3852) `protocol` fields. Adoc lists more
    # protocols for ct timeout but those aren't honoured by the JSON path.
    tcpUdpProtocol = [
      "tcp"
      "udp"
    ];

    xtType = [
      "match"
      "target"
      "watcher"
    ];

    timeUnit = [
      "second"
      "minute"
      "hour"
      "day"
      "week"
    ];
  };

  listOrSingleton = elemType: types.either elemType (types.listOf elemType);
in
{
  inherit (integerRanges) highestIntervalSize;
  inherit
    amountFits
    enumValues
    integerTypes
    limitFits
    limitFitsDescription
    listOrSingleton
    ;

  # One `types.enum` per `enumValues` entry, plus the non-enum primitives.
  types = lib.mapAttrs (_: types.enum) enumValues // {
    inherit
      comment
      ifname
      logPrefix
      namedReference
      nullLiteral
      portNumber
      prefixLength
      ;
  };
}
