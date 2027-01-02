{
  helpers,
  internal,
  lib,
  nftlib,
  ...
}:

/*
  Regression coverage for the expression-scalar injection class.
  `expression` accepts plain strings as atoms — IP addresses, enum-like
  names (`established`), ICMP types (`host-unreachable`), and set
  references (`@trusted`), which named-ref-safety.nix covers. The text
  renderer's `renderScalar` emitted these byte-for-byte into the
  surrounding statement, so a value like
  `"established\nadd chain inet fw pwned { … policy accept; }"`
  rendered as two text lines that `nft -f` parsed as two top-level
  statements — the second arbitrary attacker input.

  The fix is renderer-only: `renderScalar` asserts the scalar matches
  `nft-safe-scalar.nix`'s predicate, which accepts only a string that
  nft's lexer reads as one token. The schema accepts the others, except a
  range or prefix written as a string. The renderer assert covers the
  text path, and the JSON path is structurally safe (libnftables stores
  the literal bytes; the kernel rejects unsafe identifiers at the syscall
  boundary).
*/

let
  inherit (nftlib) dsl toJson;

  inherit (internal) nftSafeScalar;

  # Surface 1: match RHS as a bare scalar string against an LHS whose
  # values render bare. Text quotes the values of the keys that
  # lib/schema/expression-keys.nix gives a `quote`; the others (ct.state,
  # mark, etc.) fall through to renderScalar.
  # A named set's `@name` is a membership test, which `inSet` builds.
  rulesetWithMatchRhs =
    rhs:
    dsl.ruleset [
      (dsl.table "inet" "fw" {
        chains.input = {
          type = "filter";
          hook = "input";
          prio = 0;
          rules = [
            [
              ((if lib.hasPrefix "@" rhs then dsl.inSet else dsl.eq) dsl.fields.ct.state rhs)
              dsl.accept
            ]
          ];
        };
      })
    ];

  # Surface 2: scalar string element inside an anonymous set. The set
  # body type accepts arbitrary expressions; a plain string flows
  # through renderScalar at element-render time.
  rulesetWithSetElement =
    elem:
    dsl.ruleset [
      (dsl.table "inet" "fw" {
        chains.input = {
          type = "filter";
          hook = "input";
          prio = 0;
          rules = [
            [
              (dsl.inSet dsl.fields.ct.state [ elem ])
              dsl.accept
            ]
          ];
        };
      })
    ];

  # Surface 3: NAT addr expression — the schema lets `addr` be an
  # `expr`, so a bare string lands on the same renderScalar path.
  rulesetWithNatAddr =
    addr:
    dsl.ruleset [
      (dsl.table "inet" "fw" {
        chains.post = {
          type = "nat";
          hook = "postrouting";
          prio = 100;
          rules = [ [ (dsl.snat { inherit addr; }) ] ];
        };
      })
    ];

  surfaces = {
    matchRhs = rulesetWithMatchRhs;
    setElement = rulesetWithSetElement;
    natAddr = rulesetWithNatAddr;
  };

  # The UTF-8 encoding of a code point.
  utf8 = codePoint: builtins.fromJSON ''"\u${codePoint}"'';

  badInputs = {
    newline = "x\nadd chain inet fw bypass { type filter hook input priority -10; policy accept; }";
    semicolon = "x; chain bypass { policy accept; }; #";
    brace = "x{policy accept;}";
    quote = ''has " quote'';
    backslash = ''has \ backslash'';
    space = "x y";
    tab = "x\ttab";
    hash = "x#bar";
    comma = "x,y";
    empty = "";
    # nft's lexer reads a byte above 0x7F in a bare token as junk.
    noBreakSpace = "x${utf8 "00a0"}y";
    nonAscii = "x${utf8 "00e9"}";
    # nft's lexer splits each of these into several tokens, with no
    # whitespace needed: the first loaded as a further match and a verdict.
    clause = "192.0.2.1(mark)>=0accept";
    operator = "syn|ack";
    variable = "$x";
    negative = "-1";
    numberThenWord = "1accept";
    addressThenWord = "192.0.2.1accept";
    ipv6ThenWord = "2001:db8::1accept";
    wildcardThenWord = "eth*accept";
    malformedIpv6 = "2001:::1";
    nineGroupIpv6 = "1:2:3:4:5:6:7:8:9";
    eightGroupCompressedIpv6 = "1:2:3:4:5:6:7::8";
    twiceCompressedIpv6 = "1::2:3:4::5:6:7:8";
    uncompressedIpv4TailIpv6 = "1:2:3:4:5:6:192.0.2.1";
    eightGroupIpv4TailIpv6 = "1:2:3:4:5:6::192.0.2.1";
    concatenationOperator = ".";
  };

  goodInputs = {
    ipv4 = "1.2.3.4";
    ipv6 = "2001:db8::1";
    setRef = "@trusted_v4";
    icmpType = "host-unreachable";
    enumName = "established";
    number = "080";
    hexNumber = "0x1F";
    time = "1h30m";
    milliseconds = "500ms";
    mac = "00:11:22:aa:BB:cc";
    ethernetType = "8021q";
    wildcard = "eth*";
    anyIpv6 = "::";
    mappedIpv6 = "::ffff:192.0.2.1";
    sevenGroupIpv4TailIpv6 = "1:2:3:4:5::192.0.2.1";
    sevenGroupCompressedIpv6 = "1:2:3:4:5:6:7::";
    fullIpv6 = "2001:db8:0:0:0:0:0:1";
  };

  rejectionTests = lib.listToAttrs (
    lib.concatMap (
      surface:
      lib.mapAttrsToList (badName: badValue: {
        name = "testRendererRejects_${surface}_${badName}";
        value = {
          expr = nftlib.toText (surfaces.${surface} badValue);
          expectedError.msg = helpers.refusals.scalar;
        };
      }) badInputs
    ) (builtins.attrNames surfaces)
  );

  prettyRejectionTests = lib.listToAttrs (
    lib.mapAttrsToList (badName: badValue: {
      name = "testPrettyRendererRejects_matchRhs_${badName}";
      value = {
        expr = nftlib.toTextPretty (rulesetWithMatchRhs badValue);
        expectedError.msg = helpers.refusals.scalar;
      };
    }) badInputs
  );

  acceptanceTests = lib.listToAttrs (
    lib.concatMap (
      surface:
      lib.mapAttrsToList (goodName: goodValue: {
        name = "testRendererAccepts_${surface}_${goodName}";
        value = {
          expr = builtins.isString (nftlib.toText (surfaces.${surface} goodValue));
          expected = true;
        };
      }) goodInputs
    ) (builtins.attrNames surfaces)
  );

  # JSON path: libnftables stores the literal string. The kernel
  # rejects unsafe identifiers at the syscall boundary, but
  # `builtins.toJSON` itself succeeds for any string. Pin that the
  # text-path tightening didn't accidentally couple to the JSON path.
  jsonPassthroughTests = {
    testJsonAcceptsCommaScalar = {
      expr = builtins.isString (toJson (rulesetWithMatchRhs "x,y"));
      expected = true;
    };
    testJsonAcceptsNewlineScalar = {
      expr = builtins.isString (toJson (rulesetWithMatchRhs "x\ny"));
      expected = true;
    };
  };

  /*
    A bare string containing `/`: nft's JSON parser reads `10.0.0.0/8` as
    a hostname and rejects it, while text loads it as a prefix, so a typo
    such as `198.51.100.7/0` would match every address. Text refuses it
    and points to `dsl.expr.prefix`.
  */
  rawRule = expr: {
    nftables = [
      {
        add.rule = {
          family = "inet";
          table = "t";
          chain = "c";
          inherit expr;
        };
      }
    ];
  };

  saddr.payload = {
    protocol = "ip";
    field = "saddr";
  };

  matchSaddr =
    right:
    rawRule [
      {
        match = {
          left = saddr;
          op = "==";
          inherit right;
        };
      }
    ];

  rawObject = kind: body: {
    nftables = [
      {
        add.${kind} = {
          family = "inet";
          table = "t";
          name = "s";
        }
        // body;
      }
    ];
  };

  typo = "198.51.100.7/0";

  # Field label → a raw ruleset with the string `bad` in that position.
  casesWith = bad: {
    "match right" = matchSaddr bad;
    "set element" = rawObject "set" {
      type = "ipv4_addr";
      flags = [ "interval" ];
      elem = [ bad ];
    };
    "map element" = rawObject "map" {
      type = "ipv4_addr";
      map = "mark";
      flags = [ "interval" ];
      elem = [
        [
          bad
          1
        ]
      ];
    };
    "map element value" = rawObject "map" {
      type = "mark";
      map = "ipv4_addr";
      elem = [
        [
          1
          bad
        ]
      ];
    };
    "match right set element" = matchSaddr { set = [ bad ]; };
    "map lookup key" = rawRule [
      {
        mangle = {
          key.meta.key = "mark";
          value.map = {
            key = saddr;
            data.set = [
              [
                bad
                1
              ]
            ];
          };
        };
      }
    ];
    # Where the renderer knows no slot, the Refusal names the expression.
    expression = rawRule [
      {
        snat.addr = bad;
      }
    ];
  };

  barePrefixCases = casesWith typo;

  # A range written as a string, which text loads as a range and JSON
  # rejects as a hostname.
  bareRangeCases = casesWith "198.51.100.1-198.51.100.9";

  # The elements of a set on the right of a match share its field.
  fieldOf = name: if name == "match right set element" then "match right" else name;

  barePrefixTests =
    lib.mapAttrs' (name: ruleset: {
      name = "testRefusesBarePrefix_${lib.replaceStrings [ " " ] [ "_" ] name}";
      value = {
        expr = nftlib.toText ruleset;
        expectedError.msg = helpers.refusals.barePrefix (fieldOf name);
      };
    }) barePrefixCases
    // {
      testPrefixExpressionRenders = {
        expr = nftlib.toText (matchSaddr {
          prefix = {
            addr = "198.51.100.0";
            len = 24;
          };
        });
        expected = "add rule inet t c ip saddr == 198.51.100.0/24\n";
      };
    };

  bareRangeTests =
    lib.mapAttrs' (name: ruleset: {
      name = "testRefusesBareRange_${lib.replaceStrings [ " " ] [ "_" ] name}";
      value = {
        expr = nftlib.toText ruleset;
        expectedError.msg = helpers.refusals.bareRange (fieldOf name);
      };
    }) bareRangeCases
    // {
      testRangeExpressionRenders = {
        expr = nftlib.toText (matchSaddr {
          range = [
            "198.51.100.1"
            "198.51.100.9"
          ];
        });
        expected = "add rule inet t c ip saddr == 198.51.100.1-198.51.100.9\n";
      };
    };

  # A value the renderer writes against a `:`, `-`, or `/`, with which
  # nft's lexer would read it as something else: port `::8080` as an
  # address and a port, and `@s` before `-5` as a reference to `s-5`.
  adjacencyTests =
    let
      refuses = refusal: statement: {
        expr = nftlib.toText (rawRule [ statement ]);
        expectedError.msg = refusal;
      };
      matchValue = right: {
        match = {
          op = "==";
          left = saddr;
          inherit right;
        };
      };
      prefixOf =
        addr:
        matchValue {
          prefix = {
            inherit addr;
            len = 5;
          };
        };
      rangeFrom =
        low:
        matchValue {
          range = [
            low
            "5"
          ];
        };
      inherit (helpers.refusals) misreadNat noTextSpelling;
    in
    {
      testRefusesNatAddressWithPort = refuses (misreadNat "nat addr") { dnat.addr = "1:2"; };
      testRefusesNatPortWithAddress = refuses (misreadNat "nat port") { dnat.port = "::8080"; };
      testRefusesRedirectPortWithAddress = refuses (misreadNat "redirect port") {
        redirect.port = "::8080";
      };
      testRefusesNestedNatAddressWithPort = refuses (misreadNat "nat addr") {
        dnat.addr."|" = [
          "192.0.2.1"
          "1:2"
        ];
      };
      # A bare list in `dnat.addr` is refused before NAT adjacency checks,
      # because text has no list expression there.
      testRefusesListedNatAddressWithPort = refuses (noTextSpelling "expression") {
        dnat.addr = [ "1:2" ];
      };
      testRefusesNestedNatPortWithAddress = refuses (misreadNat "nat port") {
        dnat.port.elem.val = "::8080";
      };
      testRefusesNatPortRangeWithAddress = refuses (misreadNat "nat port") {
        dnat.port.range = [
          "::80"
          90
        ];
      };
      testRefusesNatPortOperationWithAddress = refuses (misreadNat "redirect port") {
        redirect.port."|" = [
          "::8080"
          1
        ];
      };
      testRefusesTproxyPortWithAddress = refuses (misreadNat "tproxy port") { tproxy.port = "::8080"; };
      testRefusesPrefixOfReference = refuses (noTextSpelling "prefix addr") (prefixOf "@s");
      testRefusesPrefixOfName = refuses (noTextSpelling "prefix addr") (prefixOf "s");
      testRefusesPrefixOfNestedName = refuses (noTextSpelling "prefix addr") (prefixOf {
        elem.val = "@s";
      });
      testRefusesPrefixOfClassId = refuses (noTextSpelling "prefix addr") (prefixOf "1:2");
      testRefusesRangeFromReference = refuses (noTextSpelling "range") (rangeFrom "@s");
      testRefusesRangeFromNestedReference = refuses (noTextSpelling "range") (rangeFrom {
        elem.val = "@s";
      });
      # Spaces keep a name apart from the `-`, which would continue it.
      testRendersRangeFromName = {
        expr = nftlib.toText (rawRule [ (rangeFrom "ssh") ]);
        expected = "add rule inet t c ip saddr == ssh - 5\n";
      };
      testRendersClassId = {
        expr = nftlib.toText (rawRule [
          {
            mangle = {
              key.meta.key = "priority";
              value = "1:a";
            };
          }
        ]);
        expected = "add rule inet t c meta priority set \"1:a\"\n";
      };
      # An IPv6 address that an expression ends with stands apart from the
      # port, which nft's lexer would read as its last group.
      testRendersNatAddressExpressionAndPort = {
        expr =
          map
            (
              addr:
              nftlib.toText (rawRule [
                {
                  dnat = {
                    inherit addr;
                    port = 80;
                  };
                }
              ])
            )
            [
              { elem.val = "2001:db8::1"; }
              {
                "|" = [
                  "2001:db8::1"
                  "::2"
                ];
              }
              {
                range = [
                  "2001:db8::1"
                  { elem.val = "2001:db8::9"; }
                ];
              }
              { elem.val = "192.0.2.1"; }
              {
                "|" = [
                  "192.0.2.0"
                  1
                ];
              }
            ];
        expected = [
          "add rule inet t c dnat to 2001:db8::1 :80\n"
          "add rule inet t c dnat to 2001:db8::1 | ::2 :80\n"
          "add rule inet t c dnat to [2001:db8::1]-2001:db8::9 :80\n"
          "add rule inet t c dnat to 192.0.2.1 :80\n"
          "add rule inet t c dnat to 192.0.2.0 | 1 :80\n"
        ];
      };
      testRendersNatAddressAndPort = {
        expr = nftlib.toText (rawRule [
          {
            dnat = {
              addr = "2001:db8::1";
              port = "ssh";
            };
          }
        ]);
        expected = "add rule inet t c dnat to [2001:db8::1]:ssh\n";
      };
      # Non-bitmask top-level match RHS stays comma-separated so nft
      # rejects it with the same bitmask error as JSON instead of ORing
      # addresses, ports, or interface names with `|`.
      testNonBitmaskMatchRhsListStaysComma = {
        expr =
          map
            (
              match:
              nftlib.toText (rawRule [
                { inherit match; }
                { accept = null; }
              ])
            )
            [
              {
                left.payload = {
                  protocol = "ip";
                  field = "saddr";
                };
                op = "in";
                right = [
                  "10.0.0.1"
                  "10.0.0.2"
                ];
              }
              {
                left.payload = {
                  protocol = "tcp";
                  field = "dport";
                };
                op = "==";
                right = [
                  22
                  80
                ];
              }
              {
                left.meta.key = "iifname";
                op = "in";
                right = [
                  "lo"
                  "eth0"
                ];
              }
              {
                left.meta.key = "l4proto";
                op = "==";
                right = [
                  "tcp"
                  "udp"
                ];
              }
            ];
        expected = [
          "add rule inet t c ip saddr 10.0.0.1, 10.0.0.2 accept\n"
          "add rule inet t c tcp dport == 22, 80 accept\n"
          "add rule inet t c meta iifname \"lo\", \"eth0\" accept\n"
          "add rule inet t c meta l4proto == tcp, udp accept\n"
        ];
      };
    };

  # Predicate-level coverage — pin the token rules directly so a future
  # refactor that loosens it breaks here.
  predicateTests = lib.listToAttrs (
    (lib.mapAttrsToList (n: v: {
      name = "testPredicateRejects_${n}";
      value = {
        expr = nftSafeScalar.isSafe v;
        expected = false;
      };
    }) badInputs)
    # A `@name` reference isn't one token: `namedReference` checks it.
    ++ (lib.mapAttrsToList (n: v: {
      name = "testPredicateAccepts_${n}";
      value = {
        expr = nftSafeScalar.isSafe v;
        expected = true;
      };
    }) (removeAttrs goodInputs [ "setRef" ]))
  );
in
barePrefixTests
// bareRangeTests
// rejectionTests
// prettyRejectionTests
// acceptanceTests
// adjacencyTests
// jsonPassthroughTests
// predicateTests
