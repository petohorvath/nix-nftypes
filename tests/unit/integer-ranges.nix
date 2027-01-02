{
  helpers,
  lib,
  nftlib,
  ...
}:

/*
  Integers that nft would truncate or wrap. schema-option-tree.nix tests
  the ends of each field's own range; this suite tests the limits that
  depend on another field (an amount and its unit, an interval set's
  `size` and its key), the values of a ct timeout's policy, the values
  only Read-back takes, and the text renderer's Refusals of a synproxy's
  `mss` and `wscale` and of a routing header's address index (ADR 0004).
*/
let
  inherit (nftlib) dsl toText types;
  inherit (helpers) refusals validates;

  table = {
    family = "inet";
    table = "t";
  };
  named = table // {
    name = "x";
  };
  one = command: { nftables = [ command ]; };
  rule =
    statement:
    one {
      add.rule = table // {
        chain = "c";
        expr = [ statement ];
      };
    };
  object = kind: body: one { add.${kind} = named // body; };

  byteRate = {
    rate = 1;
    rate_unit = "mbytes";
    per = "second";
  };

  # Rulesets holding an amount and its unit, by the field they set.
  amounts = {
    quotaVal =
      unit: val:
      rule {
        quota = {
          inherit val;
          val_unit = unit;
        };
      };
    quotaUsed =
      unit: used:
      rule {
        quota = {
          val = 1;
          inherit used;
          used_unit = unit;
        };
      };
    limitRate =
      rate_unit: rate:
      rule {
        limit = {
          inherit rate rate_unit;
          per = "second";
        };
      };
    limitObjectRate =
      rate_unit: rate:
      object "limit" {
        inherit rate rate_unit;
        per = "second";
      };
    limitBurst =
      burst_unit: burst:
      rule {
        limit = byteRate // {
          inherit burst burst_unit;
        };
      };
    limitObjectBurst = burst_unit: burst: object "limit" (byteRate // { inherit burst burst_unit; });
  };

  # The highest amount of each unit in 64 bits of bytes, and in 32.
  highest64 = {
    kbytes = 18014398509481983;
    mbytes = 17592186044415;
  };
  highest32 = {
    bytes = 4294967295;
    kbytes = 4194303;
    mbytes = 4095;
  };
  highestByAmount = {
    quotaVal = highest64;
    quotaUsed = highest64;
    limitRate = highest64;
    limitObjectRate = highest64;
    limitBurst = highest32;
    limitObjectBurst = highest32;
  };

  amountTests = lib.concatMapAttrs (
    amount: highestByUnit:
    lib.concatMapAttrs (unit: highest: {
      "test_${amount}_${unit}" = {
        expr = {
          highest = validates types.ruleset (amounts.${amount} unit highest);
          aboveHighest = validates types.ruleset (amounts.${amount} unit (highest + 1));
        };
        expected = {
          highest = true;
          aboveHighest = false;
        };
      };
    }) highestByUnit
  ) highestByAmount;

  ctTimeout = established: named // { policy = { inherit established; }; };

  addressText =
    field:
    toText (rule {
      match = {
        op = "==";
        left.exthdr = {
          name = "srh";
          inherit field;
        };
        right = "::1";
      };
    });

  synproxy = {
    mss = 1460;
    wscale = 7;
  };

  # Every text position of a synproxy's fields, by the label its Refusal
  # names.
  synproxyPositions = {
    "synproxy" = body: rule { synproxy = body; };
    "synproxy object" = object "synproxy";
  };
  synproxyTexts = synproxyPositions // {
    "create synproxy object" = body: one { create.synproxy = named // body; };
  };

  synproxyTests = lib.concatMapAttrs (
    position: ruleset:
    let
      label = if lib.hasSuffix "object" position then "synproxy object" else position;
      name = lib.replaceStrings [ " " ] [ "_" ] position;
      render = field: value: toText (ruleset (synproxy // { ${field} = value; }));
      refuses = refusal: field: value: {
        expr = render field value;
        expectedError.msg = refusal "${label} ${field}";
      };
    in
    {
      "testTextRefusesMss_${name}" = refuses refusals.tooLarge "mss" 65536;
      "testTextRefusesMssString_${name}" = refuses refusals.tooLarge "mss" "70000";
      "testTextRefusesHugeMssString_${name}" = refuses refusals.tooLarge "mss" "99999999999999999999";
      "testTextRefusesWscale_${name}" = refuses refusals.noTextSpelling "wscale" 15;
      # JSON truncates it too, so the Refusal doesn't point there.
      "testTextRefusesTruncatedWscale_${name}" = refuses refusals.tooLarge "wscale" 256;
      "testTextRefusesWscaleString_${name}" = refuses refusals.noTextSpelling "wscale" "15";
      "testTextTakesHighest_${name}" = {
        expr =
          lib.hasInfix "mss 65535" (render "mss" 65535) && lib.hasInfix "wscale 14" (render "wscale" 14);
        expected = true;
      };
    }
  ) synproxyTexts;
in
amountTests
// synproxyTests
// {
  # nft ignores a packet rate's burst unit, so it multiplies nothing.
  testPacketLimitIgnoresBurstUnit = {
    expr = validates types.ruleset (rule {
      limit = {
        rate = 1;
        per = "second";
        burst = 4294967295;
        burst_unit = "mbytes";
      };
    });
    expected = true;
  };

  # The rule holds for the merged value, so it also holds when two
  # modules each define a part of it.
  testAmountSplitOverModules = {
    expr =
      let
        option =
          (lib.evalModules {
            modules = [
              { options.quota = lib.mkOption { type = types.statementBodies.quotaBody; }; }
              { quota.val = 17592186044417; }
              { quota.val_unit = "mbytes"; }
            ];
          }).config.quota;
      in
      builtins.deepSeq option option;
    expectedError.msg = "64-bit";
  };

  testDslNamesQuotaLimit = {
    expr = dsl.quota {
      val = 17592186044417;
      valUnit = "mbytes";
    };
    expectedError.msg = "dsl\\.quota.*64-bit";
  };

  testDslNamesRange = {
    expr = dsl.ruleset [
      (dsl.table "inet" "t" {
        sets.s = {
          type = "ipv4_addr";
          size = 4294967297;
        };
      })
    ];
    expectedError.msg = "sets\\.s\\.size' is not of type `null or integer between 0 and 4294967295";
  };

  testTextAddressIndexTakesHighest = {
    expr = lib.hasInfix "srh sid[2]" (addressText "sid[2]");
    expected = true;
  };
  testTextRefusesUnnamedAddressIndex = {
    expr = addressText "sid[3]";
    expectedError.msg = refusals.addressIndex "exthdr field";
  };
  testTextRefusesWrappedAddressIndex = {
    expr = addressText "sid[257]";
    expectedError.msg = refusals.addressIndex "exthdr field";
  };

  # The kernel doubles the size of a plain interval key's set in 32 bits.
  testIntervalSize =
    let
      accepts =
        kind: body: size:
        validates types.ruleset (object kind ({ type = "ipv4_addr"; } // body // { inherit size; }));
      interval.flags = [ "interval" ];
      highest = 2147483647;
      concatenation.type = [
        "ipv4_addr"
        "inet_service"
      ];
      typeofConcatenation.type.typeof.concat = [
        dsl.fields.ip.saddr
        dsl.fields.tcp.dport
      ];
    in
    {
      expr = {
        set = accepts "set" interval highest;
        wideSet = accepts "set" interval (highest + 1);
        wideSingleFlag = accepts "set" { flags = "interval"; } (highest + 1);
        wideMap = accepts "map" (interval // { map = "mark"; }) (highest + 1);
        widePlain = accepts "set" { } (highest + 1);
        wideConcatenation = accepts "set" (interval // concatenation) (highest + 1);
        wideTypeof = accepts "set" (interval // typeofConcatenation) (highest + 1);
        # A kernel that doesn't double the size can list more.
        listed = validates types.ruleset (one {
          set =
            named
            // interval
            // {
              type = "ipv4_addr";
              size = highest + 1;
            };
        });
      };
      expected = {
        set = true;
        wideSet = false;
        wideSingleFlag = false;
        wideMap = false;
        widePlain = true;
        wideConcatenation = true;
        wideTypeof = true;
        listed = true;
      };
    };

  # nft's `timeout never`, as it lists it.
  testListedElementNeverExpires = {
    expr = validates types.ruleset (one {
      set = named // {
        type = "ipv4_addr";
        elem = [
          {
            elem = {
              val = "192.0.2.1";
              timeout = 18446744073709551;
            };
          }
        ];
      };
    });
    expected = true;
  };

  testCtTimeoutPolicy = {
    expr = lib.mapAttrs (_: validates types.ruleset) {
      highest = one { add."ct timeout" = ctTimeout 4294967; };
      aboveHighest = one { add."ct timeout" = ctTimeout 4294968; };
      # A kernel that ticks slower than 1000 times a second can list more.
      listed = one { "ct timeout" = ctTimeout 4294968; };
      listedAboveWidth = one { "ct timeout" = ctTimeout 4294967296; };
    };
    expected = {
      highest = true;
      aboveHighest = false;
      listed = true;
      listedAboveWidth = false;
    };
  };
}
