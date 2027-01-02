{
  helpers,
  lib,
  nftlib,
  ...
}:

/*
  Strings that nft's text reads as a keyword where the renderer writes a
  value bare. `ct mark set` starts an assignment, and the `skuid` of
  `meta mark set skuid` selects the socket's user, so text loaded another
  rule than the ruleset holds, where nft's JSON parser reads a symbol. Each
  position refuses the keywords that nft's grammar doesn't take there as a
  value, and keeps the others. The `*-loads-as-*-in-text` cases of
  ../fixtures/nft-misbehaviour.nix load such a text with nft.
*/
let
  inherit (nftlib) toText;
  inherit (helpers) refusals;

  rule = expr: {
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

  textOf = statement: toText (rule [ statement ]);

  matchOf = left: op: right: { match = { inherit left op right; }; };
  markIs = matchOf { meta.key = "mark"; } "==";

  setMark = value: {
    mangle = {
      key.meta.key = "mark";
      inherit value;
    };
  };

  addToSet = elem: {
    set = {
      op = "add";
      set = "@s";
      inherit elem;
    };
  };

  addToMap = elem: data: {
    map = {
      op = "add";
      map = "@m";
      inherit elem data;
    };
  };

  vmapOn = key: {
    vmap = {
      inherit key;
      data.set = [
        [
          1
          { accept = null; }
        ]
      ];
    };
  };

  refuses = field: statement: {
    expr = textOf statement;
    expectedError.msg = refusals.keywordValue field;
  };

  # Each of `words` renders bare in the text `expected` gives.
  rendersEach = words: statementOf: expected: {
    expr = lib.genAttrs words (word: textOf (statementOf word));
    expected = lib.genAttrs words (word: "add rule inet t c ${expected word}\n");
  };

  # The keywords nft's grammar takes as a value in a match, a set, and a
  # value to set (keyword_expr and boolean_expr in src/parser_bison.y).
  symbolWords = [
    "arp"
    "destroy"
    "dnat"
    "ecn"
    "ether"
    "exists"
    "ip"
    "ip6"
    "last"
    "missing"
    "reset"
    "snat"
    "vlan"
  ];

  # Those it takes only in a match and a set (primary_rhs_expr).
  protocolWords = [
    "ah"
    "comp"
    "dccp"
    "esp"
    "gre"
    "icmp"
    "icmpv6"
    "igmp"
    "redirect"
    "sctp"
    "tcp"
    "udp"
    "udplite"
  ];

  refusalTests = {
    # `ct mark set meta mark counter accept` set the ct mark and accepted
    # every packet.
    testRefusesFlagValues = {
      expr = toText (rule [
        (matchOf { ct.key = "mark"; } "in" "set")
        (matchOf { meta.key = "mark"; } "in" "counter")
        { accept = null; }
      ]);
      expectedError.msg = refusals.keywordValue "match right";
    };
    testRefusesMatchValue = refuses "match right" (markIs "ne");
    testRefusesListedMatchValue = refuses "match right" (markIs [
      1
      "set"
    ]);
    testRefusesMatchOperand = refuses "match right" (markIs {
      "|" = [
        1
        "set"
      ];
    });
    testRefusesMatchRangeEnd = refuses "match right" (markIs {
      range = [
        1
        "mark"
      ];
    });
    testRefusesMatchSetElement = refuses "match right" (markIs {
      set = [
        1
        "mark"
      ];
    });
    testRefusesMatchConcatComponent = refuses "match right" (
      matchOf
        {
          concat = [
            { meta.key = "mark"; }
            { meta.key = "iifname"; }
          ];
        }
        "=="
        {
          concat = [
            "mark"
            "eth0"
          ];
        }
    );

    testRefusesMangleValue = refuses "mangle value" (setMark "skuid");
    # Only `meta` makes this word a keyword, for `meta ipsec`, and its scanner
    # state still holds after `set`.
    testRefusesMetaAliasMangleValue = refuses "mangle value" (setMark "secpath");
    testRefusesMangleOperand = refuses "mangle value" (setMark {
      "|" = [
        { meta.key = "mark"; }
        "cgroup"
      ];
    });
    # nft's text takes it in a match, but fails to parse it after `set`.
    testRefusesProtocolMangleValue = refuses "mangle value" (setMark "gre");

    testRefusesSetElement = refuses "set elem" (addToSet "skuid");
    testRefusesSetElementWithTimeout = refuses "set elem" (addToSet {
      elem = {
        val = "skuid";
        timeout = 60;
      };
    });
    # Text loads `010` as 8 into a set of type `uid`, where JSON loads 10.
    testRefusesMisreadSetElementWithTimeout = {
      expr = textOf (addToSet {
        elem = {
          val = "010";
          timeout = 60;
        };
      });
      expectedError.msg = refusals.unidentified "set elem";
    };
    testRefusesSetElementComponent = refuses "set elem" (addToSet {
      concat = [
        { meta.key = "mark"; }
        "skuid"
      ];
    });
    testRefusesMapElement = refuses "map elem" (addToMap "skuid" 1);
    testRefusesMapData = refuses "map data" (addToMap 1 "skuid");
    testRefusesVmapKey = refuses "vmap key" (vmapOn "skuid");
    testRefusesMeterKey = refuses "meter key" {
      meter = {
        name = "m";
        key = "skuid";
        stmt.counter = null;
      };
    };
    testRefusesFirstOperandInKey = refuses "vmap key" (vmapOn {
      "&" = [
        "ecn"
        1
      ];
    });
    testRefusesSelectorOperandInKey = refuses "vmap key" (vmapOn {
      "&" = [
        { meta.key = "mark"; }
        "skuid"
      ];
    });
    # No keyword is a whole value in these positions.
    testRefusesProtocolSetElement = refuses "set elem" (addToSet "tcp");
    testRefusesSymbolMapData = refuses "map data" (addToMap 1 "ip");

    testRefusesHashedKeyword = refuses "jhash expr" (setMark {
      jhash = {
        expr = "skuid";
        mod = 2;
      };
    });
    testRefusesMapLookupKey = refuses "map lookup key" (setMark {
      map = {
        key = "skuid";
        data = "@m";
      };
    });
    # The check holds wherever an expression goes.
    testRefusesNatAddress = refuses "expression" { dnat.addr = "mark"; };
    testRefusesCommandElement = {
      expr = toText {
        nftables = [
          {
            add.element = {
              family = "inet";
              table = "t";
              name = "s";
              elem = [ "mark" ];
            };
          }
        ];
      };
      expectedError.msg = refusals.keywordValue "element";
    };
  };

  acceptanceTests = {
    testRendersMatchWords = rendersEach (symbolWords ++ protocolWords) (matchOf {
      meta.key = "l4proto";
    } "in") (word: "meta l4proto ${word}");
    testRendersMangleWords = rendersEach symbolWords (value: {
      mangle = {
        key.ct.key = "event";
        inherit value;
      };
    }) (word: "ct event set ${word}");
    # Keywords only in a scanner state that has ended by then.
    testRendersScopedWords = rendersEach [
      "label"
      "original"
      "reply"
    ] (matchOf { ct.key = "status"; } "==") (word: "ct status == ${word}");
    # Quoted, a keyword is the string JSON loads.
    testRendersQuotedKeyword = {
      expr = textOf (matchOf { meta.key = "iifkind"; } "==" "set");
      expected = ''
        add rule inet t c meta iifkind == "set"
      '';
    };
    testRendersQuotedProtocolMangleValue = {
      expr = textOf {
        mangle = {
          key.ct.key = "helper";
          value = "gre";
        };
      };
      expected = ''
        add rule inet t c ct helper set "gre"
      '';
    };
    testRendersQuotedMangleKeyword = {
      expr = textOf {
        mangle = {
          key.meta.key = "priority";
          value = "skuid";
        };
      };
      expected = ''
        add rule inet t c meta priority set "skuid"
      '';
    };
    # nft's text takes these words as a later operand, but not alone or first.
    testRendersOperandInKey = {
      expr = textOf (vmapOn {
        "&" = [
          {
            payload = {
              protocol = "tcp";
              field = "flags";
            };
          }
          {
            "|" = [
              "syn"
              "ecn"
            ];
          }
        ];
      });
      expected = "add rule inet t c tcp flags & (syn | ecn) vmap { 1 : accept }\n";
    };
    testRendersProtocolOperandInElement = {
      expr = textOf (addToSet {
        "&" = [
          { meta.key = "mark"; }
          "tcp"
        ];
      });
      expected = "add rule inet t c add @s { meta mark & tcp }\n";
    };
    # The flags that are keywords render quoted, where the type is known.
    testRendersQuotedFlags = {
      expr = map textOf [
        {
          mangle = {
            key.ct.key = "event";
            value = [
              "mark"
              "label"
            ];
          };
        }
        (vmapOn {
          "&" = [
            { ct.key = "event"; }
            "secmark"
          ];
        })
      ];
      expected = [
        ''
          add rule inet t c ct event set "mark" | label
        ''
        ''
          add rule inet t c ct event & "secmark" vmap { 1 : accept }
        ''
      ];
    };
    # Any other keyword is still refused there.
    testRefusesSelectorFlag = refuses "mangle value" {
      mangle = {
        key.ct.key = "event";
        value = "skuid";
      };
    };
    # An operation quotes the strings its key needs quoted.
    testRendersQuotedOperandInKey = {
      expr = textOf (vmapOn {
        "&" = [
          { meta.key = "skuid"; }
          "mark"
        ];
      });
      expected = ''
        add rule inet t c meta skuid & "mark" vmap { 1 : accept }
      '';
    };
    testRendersSelectorElement = {
      expr = textOf (addToMap { meta.key = "skuid"; } { meta.key = "mark"; });
      expected = "add rule inet t c add @m { meta skuid : meta mark }\n";
    };
  };
in
refusalTests // acceptanceTests
