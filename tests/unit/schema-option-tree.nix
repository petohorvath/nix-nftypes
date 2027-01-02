{
  helpers,
  lib,
  nftlib,
  ...
}:

/*
  Schema tests generated from the option tree (tests/helpers/
  option-tree.nix). For every field of every body and every tag of every
  tagged union reachable from `nftlib.types`:

  - a value of the wrong type is rejected;
  - an optional field left out still validates, and declares its null
    default;
  - an integer field accepts its lowest value and rejects one below it,
    and a range also accepts its highest value and rejects one above it;
  - a field holding an enum accepts each of its members, and so does
    each public enum type.

  The ranges' ends come from the hand-written `expectedRanges`, so a
  changed bound fails. `testGeneratedCounts` pins how many tests each
  kind produced, so a generator that silently produces fewer fails.
*/
let
  inherit (helpers) optionTree;

  # Every public schema type, by its path under `nftlib.types`; the
  # namespaces `expressionBodies`, `statementBodies` and `objectBodies`
  # hold the bodies.
  roots = lib.concatMapAttrs (
    name: value:
    if value._type or null == "option-type" then
      { ${name} = value; }
    else if builtins.isAttrs value then
      lib.mapAttrs' (member: lib.nameValuePair "${name}.${member}") (
        lib.filterAttrs (_: member: member._type or null == "option-type") value
      )
    else
      { }
  ) nftlib.types;

  # The ends of every `types.ints.between` field, from nft and the kernel,
  # written out here and not read from lib/integer-ranges.nix. Read-back
  # lists an object with its handle, a body of its own.
  expectedRanges =
    let
      over = range: paths: lib.genAttrs paths (_: range);
      seconds64 = over [
        0
        18446744073709551
      ];
      uint8 = over [
        0
        255
      ];
      uint16 = over [
        0
        65535
      ];
      uint32 = over [
        0
        4294967295
      ];
    in
    uint8 [
      # nft refuses a DCCP option type and an IPsec spnum above 255.
      "expressionBodies.dccpOptionBody.type"
      "expressionBodies.ipsecBody.spnum"
      "expressionBodies.tcpOptionRawBody.base"
      "objectBodies.ctExpectationBody.size"
      "objectBodies.synproxyBody.wscale"
      "objectBodies.tunnelBody.tos"
      "objectBodies.tunnelBody.ttl"
      "objectBodies.tunnelGeneveOptionBody.opt-type"
      "readBackObject.ct expectation.size"
      "readBackObject.synproxy.wscale"
      "statementBodies.synproxyBody|3.wscale"
    ]
    // uint16 [
      "expressionBodies.tcpOptionRawBody.offset"
      "objectBodies.ctExpectationBody.dport"
      "objectBodies.synproxyBody.mss"
      "objectBodies.tunnelBody.dport"
      "objectBodies.tunnelBody.sport"
      "objectBodies.tunnelGeneveOptionBody.class"
      "readBackObject.ct expectation.dport"
      "readBackObject.synproxy.mss"
      "statementBodies.logBody|1.group"
      "statementBodies.logBody|1.queue-threshold"
      "statementBodies.synproxyBody|3.mss"
    ]
    // uint32 [
      "expressionBodies.jhashBody.offset"
      "expressionBodies.jhashBody.seed"
      "expressionBodies.numgenBody.offset"
      "expressionBodies.payloadRawBody.len"
      "expressionBodies.payloadRawBody.offset"
      "expressionBodies.symhashBody.offset"
      "expressionBodies.tcpOptionRawBody.len"
      "objectBodies.ctCountBody.val"
      "objectBodies.ctExpectationBody.timeout"
      "objectBodies.limitBody.burst"
      "objectBodies.mapBody.size"
      "objectBodies.setBody.size"
      "objectBodies.tunnelBody.id"
      "objectBodies.tunnelErspanV1Body.index"
      "objectBodies.tunnelVxlanBody.gbp"
      "readBackObject.ct count.val"
      "readBackObject.ct expectation.timeout"
      "readBackObject.limit.burst"
      "readBackObject.map.size"
      "readBackObject.set.size"
      "statementBodies.ctCountBody|2.val"
      "statementBodies.limitBody|2.burst"
      "statementBodies.logBody|1.snaplen"
      "statementBodies.meterBody.size"
    ]
    # A modulus is at least 1.
    //
      over
        [ 1 4294967295 ]
        [
          "expressionBodies.jhashBody.mod"
          "expressionBodies.numgenBody.mod"
          "expressionBodies.symhashBody.mod"
        ]
    # A chain's priority is a signed 32-bit integer.
    //
      over
        [
          (-2147483648)
          2147483647
        ]
        [
          "objectBodies.chainBody.prio"
          "objectBodies.flowtableBody.prio"
          "readBackObject.chain.prio"
          "readBackObject.flowtable.prio"
        ]
    # Seconds that nft converts to 64 bits of milliseconds.
    // seconds64 [
      "expressionBodies.elemBody.expires"
      "expressionBodies.elemReadBackBody.expires"
      "expressionBodies.elemReadBackBody.timeout"
      "objectBodies.mapBody.timeout"
      "objectBodies.setBody.timeout"
      "readBackObject.map.timeout"
      "readBackObject.set.timeout"
    ]
    # An input element's, without the 0 that nft takes as unset.
    // over [ 1 18446744073709551 ] [ "expressionBodies.elemBody.timeout" ]
    # Seconds that nft converts to 32 bits of milliseconds.
    //
      over
        [ 0 4294967 ]
        [
          "objectBodies.mapBody.gc-interval"
          "objectBodies.setBody.gc-interval"
          "readBackObject.map.gc-interval"
          "readBackObject.set.gc-interval"
        ]
    // {
      # An IPv6 prefix is at most 128 bits.
      "expressionBodies.prefixBody.len" = [
        0
        128
      ];
      # From rt0's first field, `reserved`, to its third, `addr[2]`.
      "expressionBodies.exthdrBody.offset" = [
        0
        2
      ];
      # The kernel keeps 6 bits.
      "objectBodies.tunnelErspanV2Body.hwid" = [
        0
        63
      ];
    };

  # Optional fields the body's own check needs: nft fails a FIB lookup
  # without `saddr` or `daddr` among its flags, and an IPsec key without
  # a direction.
  requiredByCheck = [
    "expressionBodies.fibBody.flags"
    "expressionBodies.ipsecBody.dir"
  ];

  # Fields the body's check accepts only beside another one: nft ignores
  # a log's snaplen and queue threshold without a group, a reject's code
  # without an ICMP type, and an `offset` on anything but a field of rt0.
  besideFields = {
    "expressionBodies.exthdrBody.offset" = {
      name = "rt0";
      field = "addr[1]";
    };
    "statementBodies.logBody|1.queue-threshold".group = 1;
    "statementBodies.logBody|1.snaplen".group = 1;
    "statementBodies.rejectBody|1.expr".type = "icmpx";
  }
  # A chain takes a `prio` only with a `type` and a `hook`.
  // lib.genAttrs [ "objectBodies.chainBody.prio" "readBackObject.chain.prio" ] (_: {
    type = "filter";
    hook = "input";
  });

  # For a field whose members the body's check accepts only beside
  # another value, the body each member is tested in.
  memberBodies = {
    # A direction needs a key that takes one.
    "expressionBodies.ctBody.dir" = dir: {
      key = "saddr";
      inherit dir;
    };
    # Any flag, beside the `saddr` a FIB lookup needs.
    "expressionBodies.fibBody.flags" = flag: {
      result = "oif";
      flags = lib.unique [
        flag
        "saddr"
      ];
    };
    # `op = "in"` needs a bare bitmask key (or a set on the right).
    "statementBodies.matchBody.op" = op: {
      left.ct.key = "state";
      right = "established";
      inherit op;
    };
  };

  # Fields the generator can't handle, each with its reason.
  notGenerated = { };

  fields = builtins.filter (field: !(notGenerated ? ${field.path})) (optionTree.fieldsFrom roots);

  testsByField = map (
    field:
    lib.mapAttrs' (kind: test: lib.nameValuePair "test_${kind}_${field.path}" test) (
      optionTree.fieldTests (
        field
        // {
          range = expectedRanges.${field.path} or null;
          requiredByCheck = builtins.elem field.path requiredByCheck;
          beside = besideFields.${field.path} or { };
        }
      )
    )
  ) fields;

  memberTests = map (
    field:
    lib.mapAttrs' (member: test: lib.nameValuePair "test_member_${field.path}.${member}" test) (
      optionTree.memberTests (field // { memberBody = memberBodies.${field.path} or null; })
    )
  ) fields;

  enumTests = map (
    enum:
    lib.mapAttrs' (member: test: lib.nameValuePair "test_enum_${enum.path}.${member}" test) (
      optionTree.enumTests enum
    )
  ) (optionTree.enumsFrom roots);

  bodyTests = map (body: { "test_body_${body.path}" = optionTree.bodyTest body; }) (
    optionTree.bodiesFrom roots
  );

  generatedTests = lib.mergeAttrsList (bodyTests ++ testsByField ++ memberTests ++ enumTests);

  countByKind = lib.foldl' (
    counts: tests:
    lib.foldl' (
      counts: name:
      let
        kind = builtins.head (builtins.match "test_([^_]+)_.*" name);
      in
      counts // { ${kind} = (counts.${kind} or 0) + 1; }
    ) counts (builtins.attrNames tests)
  ) { } (bodyTests ++ testsByField ++ memberTests ++ enumTests);
in
generatedTests
// {
  testGeneratedCounts = {
    expr = countByKind // {
      fields = builtins.length fields;
    };
    expected = {
      fields = 748;
      body = 104;
      wrongType = 748;
      accepted = 266;
      omitted = 240;
      lowest = 119;
      belowLowest = 119;
      highest = 68;
      aboveHighest = 68;
      member = 600;
      enum = 196;
    };
  };

  testExpectedRangesAreTheRangeFields = {
    expr = lib.naturalSort (map (field: field.path) (builtins.filter optionTree.isRange fields));
    expected = lib.naturalSort (builtins.attrNames expectedRanges);
  };

  /*
    Every other integer field declares a range. nft keeps these in 64
    bits, but for `count`, which its JSON parser doesn't read, and
    `json_schema_version`, which it only compares. A `rate`, a quota's
    `val`, and a `used` are also checked with their unit
    (integer-ranges.nix).
  */
  testOnlyWideIntegersHaveNoRange = {
    expr = lib.unique (map (field: field.field) (builtins.filter optionTree.isUnbounded fields));
    expected = [
      "index"
      "bytes"
      "packets"
      "handle"
      "rate"
      "json_schema_version"
      "used"
      "count"
      "val"
    ];
  };

  testBesideFieldsExist = {
    expr = builtins.attrNames (removeAttrs besideFields (map (field: field.path) fields));
    expected = [ ];
  };

  testNotGeneratedFieldsExist = {
    expr = builtins.attrNames (
      removeAttrs notGenerated (map (field: field.path) (optionTree.fieldsFrom roots))
    );
    expected = [ ];
  };
}
