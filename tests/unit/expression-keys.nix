{
  helpers,
  internal,
  lib,
  nftlib,
  ...
}:

/*
  How text writes a string compared with each meta, ct, fib, and osf key.
  The tests cover every key of lib/schema/expression-keys.nix, so a new
  key is tested as soon as it has an entry. They hold the renderer to the
  table, whose quoted keys `testQuotedKeyInventory` pins; the
  `expression-keys-misread-value` Integration case asks nft whether a key
  needs quoting.
*/
let
  inherit (internal) expressionKeys;
  inherit (nftlib) toText;

  # A rule holding `statements`, as a Raw attrset.
  rawRule = statements: {
    nftables = [
      {
        add.rule = {
          family = "inet";
          table = "t";
          chain = "c";
          expr = statements;
        };
      }
    ];
  };

  textOfMatch =
    left: right:
    toText (rawRule [
      {
        match = {
          op = "==";
          inherit left right;
        };
      }
    ]);

  # The rule's text as far as the match's right side.
  matchTextOf = left: lib.removeSuffix "0\n" (textOfMatch left 0);

  # The expression of `key`, with the Refinement it needs.
  expressionOf = tag: key: {
    ${tag} =
      if tag == "fib" then
        {
          result = key;
          flags = [ "saddr" ];
        }
      else
        {
          inherit key;
        }
        // lib.optionalAttrs (tag == "ct" && builtins.elem key expressionKeys.ctKeysNeedingDir) {
          dir = "original";
        };
  };

  # One test for each key, from its expression.
  forEveryKey =
    name: test:
    lib.concatMapAttrs (
      tag: keys:
      lib.listToAttrs (
        map (key: lib.nameValuePair "${name}_${tag}_${key}" (test (expressionOf tag key))) keys
      )
    ) expressionKeys.keysByTag;

  quotingTests = forEveryKey "testValueQuoting" (expression: {
    expr = textOfMatch expression "010";
    expected =
      matchTextOf expression
      + (if expressionKeys.quoteOf expression == null then "010" else ''"010"'')
      + "\n";
  });

  # A `@name` reference and an integer mean the same bare.
  bareTests = forEveryKey "testReferenceAndIntegerStayBare" (expression: {
    expr = map (textOfMatch expression) [
      "@s"
      10
    ];
    expected = map (value: "${matchTextOf expression}${value}\n") [
      "@s"
      "10"
    ];
  });

  # The keys text quotes, written out: the Integration case tells a quoted
  # value from a bare one, but not the two ways of quoting apart.
  testQuotedKeyInventory = {
    expr = lib.genAttrs [ "ifname" "string" ] (
      quote:
      lib.filterAttrs (_: keys: keys != [ ]) (
        lib.mapAttrs (
          tag: builtins.filter (key: expressionKeys.quoteOf (expressionOf tag key) == quote)
        ) expressionKeys.keysByTag
      )
    );
    expected = {
      ifname = {
        fib = [ "oifname" ];
        meta = [
          "iifname"
          "oifname"
          "ibrname"
          "obrname"
          "sdifname"
          "ibriport"
          "obriport"
        ];
      };
      string = {
        ct = [
          "expiration"
          "helper"
        ];
        fib = [ "oif" ];
        meta = [
          "priority"
          "iif"
          "oif"
          "skuid"
          "iifkind"
          "oifkind"
          "time"
          "hour"
          "sdif"
          "ibrhwaddr"
        ];
        osf = [
          "name"
          "version"
        ];
      };
    };
  };

  quotedKeys = lib.concatLists (
    lib.mapAttrsToList (
      tag: keys: builtins.filter (e: expressionKeys.quoteOf e == "string") (map (expressionOf tag) keys)
    ) expressionKeys.keysByTag
  );

  exactTests = {
    # `ibriport` is quoted as the key it is an alias of.
    testAliasIsQuotedAsItsTarget = {
      expr = textOfMatch { meta.key = "ibriport"; } "010";
      expected = "add rule inet t c meta ibriport == \"010\"\n";
    };

    testQuotesOrdinaryValues = {
      expr = [
        (textOfMatch { meta.key = "time"; } "2024-06-01 10:00")
        (textOfMatch { meta.key = "iifkind"; } "a:b")
        (textOfMatch { ct.key = "helper"; } "my helper")
        (textOfMatch { meta.key = "skuid"; } "root")
        (textOfMatch { ct.key = "state"; } "established")
      ];
      expected = [
        "add rule inet t c meta time == \"2024-06-01 10:00\"\n"
        "add rule inet t c meta iifkind == \"a:b\"\n"
        "add rule inet t c ct helper == \"my helper\"\n"
        "add rule inet t c meta skuid == \"root\"\n"
        "add rule inet t c ct state == established\n"
      ];
    };

    testQuotesRangeEnds = {
      expr = [
        (textOfMatch { meta.key = "hour"; } {
          range = [
            "10:00"
            "12:00:30"
          ];
        })
        (textOfMatch { meta.key = "skuid"; } {
          set = [
            {
              range = [
                "010"
                20
              ];
            }
          ];
        })
      ];
      expected = [
        "add rule inet t c meta hour == \"10:00\"-\"12:00:30\"\n"
        "add rule inet t c meta skuid == { \"010\"-20 }\n"
      ];
    };

    testQuotesConcatenationComponents = {
      expr =
        textOfMatch
          {
            concat = [
              { meta.key = "iif"; }
              { meta.key = "mark"; }
              { ct.key = "helper"; }
            ];
          }
          {
            set = [
              {
                concat = [
                  "010"
                  "010"
                  "010"
                ];
              }
            ];
          };
      expected = "add rule inet t c meta iif . meta mark . ct helper == { \"010\" . 010 . \"010\" }\n";
    };

    testQuotesVmapKeys = {
      expr = toText (rawRule [
        {
          vmap = {
            key.ct.key = "helper";
            data.set = [
              [
                "010"
                { accept = null; }
              ]
            ];
          };
        }
      ]);
      expected = "add rule inet t c ct helper vmap { \"010\" : accept }\n";
    };

    # nft lists a map element with a comment as a pair whose key is an
    # `elem`.
    testQuotesMapKeysWithOptions = {
      expr = toText (rawRule [
        {
          vmap = {
            key.meta.key = "hour";
            data.set = [
              [
                {
                  elem = {
                    val.range = [
                      "10:00"
                      "12:00"
                    ];
                    comment = "lunch";
                  };
                }
                { accept = null; }
              ]
            ];
          };
        }
      ]);
      expected = "add rule inet t c meta hour vmap { \"10:00\"-\"12:00\" comment \"lunch\" : accept }\n";
    };

    testQuotesTypeofSetElements = {
      expr = toText {
        nftables = [
          {
            add.set = {
              family = "inet";
              table = "t";
              name = "s";
              type.typeof.ct.key = "helper";
              elem = [ "010" ];
            };
          }
        ];
      };
      expected = "add set inet t s { typeof ct helper; elements = { \"010\" }; }\n";
    };

    # A Raw attrset can hold any value where the key goes.
    testUnknownKeyRendersValueBare = {
      expr = map (left: textOfMatch left "010") [
        { meta.key = "nonesuch"; }
        { meta.key = 5; }
      ];
      expected = [
        "add rule inet t c meta nonesuch == 010\n"
        "add rule inet t c meta 5 == 010\n"
      ];
    };
  };

  refusalTests = {
    # Quoting is not escaping (ADR 0004).
    testRefusesUnsafeQuotedString = {
      expr = map (
        left:
        map (value: (builtins.tryEval (textOfMatch left value)).success) [
          ''a"b''
          ''a\b''
          "a\nadd table ip x"
        ]
      ) quotedKeys;
      expected = map (_: [
        false
        false
        false
      ]) quotedKeys;
    };
    testRefusalNamesTheField = {
      expr = textOfMatch { meta.key = "iifkind"; } ''a"b'';
      expectedError.msg = helpers.refusals.quotedString "match right";
    };
  };
in
quotingTests
// bareTests
// exactTests
// refusalTests
// {
  inherit testQuotedKeyInventory;
}
