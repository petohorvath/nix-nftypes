{
  helpers,
  internal,
  lib,
  nftlib,
  ...
}:

/*
  How text writes a string that is a value of an Expression key, a
  hardware address, or a datatype: alone, in a prefix, range, or
  operation, or as a value to set. The key tests cover every key of
  lib/schema/expression-keys.nix, so a new key is tested as soon as it has
  an entry. They hold the renderer to the table, whose quoted keys
  `testQuotedKeyInventory` pins; the `*-misread-value` Integration cases
  ask nft whether a key, field, or datatype needs quoting.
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
    expr = lib.genAttrs [ "ifname" "string" "symbol" ] (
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
        ct = [ "helper" ];
        meta = [
          "iifkind"
          "oifkind"
        ];
        osf = [
          "name"
          "version"
        ];
      };
      symbol = {
        ct = [ "expiration" ];
        fib = [ "oif" ];
        meta = [
          "priority"
          "iif"
          "oif"
          "skuid"
          "time"
          "hour"
          "sdif"
          "ibrhwaddr"
        ];
      };
    };
  };

  # Every key that takes any quoted string, so not an interface name.
  quotedKeys = lib.concatLists (
    lib.mapAttrsToList (
      tag: keys:
      builtins.filter (
        e:
        builtins.elem (expressionKeys.quoteOf e) [
          "string"
          "symbol"
        ]
      ) (map (expressionOf tag) keys)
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

    testQuotesHardwareAddresses = {
      expr =
        map
          (
            payload:
            map (textOfMatch { inherit payload; }) [
              "010"
              "aa:bb:cc:dd:ee:ff"
            ]
          )
          [
            {
              protocol = "ether";
              field = "saddr";
            }
            {
              protocol = "ether";
              field = "daddr";
            }
            {
              protocol = "arp";
              field = "saddr ether";
            }
            {
              protocol = "arp";
              field = "daddr ether";
            }
            {
              tunnel = "vxlan";
              protocol = "ether";
              field = "saddr";
            }
          ];
      expected =
        map
          (field: [
            "add rule inet t c ${field} == \"010\"\n"
            "add rule inet t c ${field} == \"aa:bb:cc:dd:ee:ff\"\n"
          ])
          [
            "ether saddr"
            "ether daddr"
            "arp saddr ether"
            "arp daddr ether"
            "vxlan ether saddr"
          ];
    };

    testOtherPayloadFieldsRenderBare = {
      expr = map (payload: textOfMatch { inherit payload; } "010") [
        {
          protocol = "ether";
          field = "type";
        }
        {
          protocol = "arp";
          field = "saddr ip";
        }
      ];
      expected = [
        "add rule inet t c ether type == 010\n"
        "add rule inet t c arp saddr ip == 010\n"
      ];
    };

    testQuotesPrefixAddresses = {
      expr = [
        (textOfMatch { meta.key = "iifname"; } {
          prefix = {
            addr = "010";
            len = 8;
          };
        })
        (textOfMatch { osf.key = "version"; } {
          set = [
            {
              prefix = {
                addr = "Linux:3.0";
                len = 48;
              };
            }
          ];
        })
      ];
      expected = [
        "add rule inet t c meta iifname == \"010\"/8\n"
        "add rule inet t c osf version == { \"Linux:3.0\"/48 }\n"
      ];
    };

    # An operation takes its key from any operand, at any depth, and gives
    # it to the value it is compared with.
    testQuotesOperands = {
      expr = [
        (textOfMatch {
          "&" = [
            { meta.key = "skuid"; }
            "010"
          ];
        } "020")
        (textOfMatch {
          "|" = [
            {
              "&" = [
                { meta.key = "skuid"; }
                "010"
              ];
            }
            "020"
          ];
        } { set = [ "030" ]; })
        (textOfMatch { meta.key = "iifname"; } {
          "|" = [
            "010"
            "020"
          ];
        })
        (textOfMatch
          {
            concat = [
              {
                "&" = [
                  { meta.key = "iif"; }
                  "010"
                ];
              }
              { meta.key = "mark"; }
            ];
          }
          {
            concat = [
              "020"
              "030"
            ];
          }
        )
      ];
      expected = [
        "add rule inet t c meta skuid & \"010\" == \"020\"\n"
        "add rule inet t c meta skuid & \"010\" | \"020\" == { \"030\" }\n"
        "add rule inet t c meta iifname == \"010\" | \"020\"\n"
        "add rule inet t c meta iif & \"010\" . meta mark == \"020\" . 030\n"
      ];
    };

    testOperandsOfAnUnquotedKeyRenderBare = {
      expr = textOfMatch {
        "&" = [
          { meta.key = "mark"; }
          "010"
        ];
      } "020";
      expected = "add rule inet t c meta mark & 010 == 020\n";
    };

    # An operation in a statement takes its key the same way.
    testQuotesMangleOperands = {
      expr = toText (rawRule [
        {
          mangle = {
            key.meta.key = "mark";
            value."&" = [
              { meta.key = "iif"; }
              "010"
            ];
          };
        }
      ]);
      expected = "add rule inet t c meta mark set meta iif & \"010\"\n";
    };

    # A value to set is one of the key it sets.
    testQuotesMangleValues = {
      expr =
        map
          (
            { key, value }:
            toText (rawRule [
              { mangle = { inherit key value; }; }
            ])
          )
          [
            {
              key.payload = {
                protocol = "ether";
                field = "saddr";
              };
              value = "010";
            }
            {
              key.payload = {
                protocol = "arp";
                field = "daddr ether";
              };
              value = "aa:bb:cc:dd:ee:ff";
            }
            {
              key.meta.key = "priority";
              value = "1:10";
            }
            {
              key.meta.key = "mark";
              value = "010";
            }
          ];
      expected = [
        "add rule inet t c ether saddr set \"010\"\n"
        "add rule inet t c arp daddr ether set \"aa:bb:cc:dd:ee:ff\"\n"
        "add rule inet t c meta priority set \"1:10\"\n"
        "add rule inet t c meta mark set 010\n"
      ];
    };

    # nft's JSON parser reads these words as numbers, as its text does when
    # they are bare. Quoted, `meta priority "tcp"` loaded as `none`.
    testConstantWordsRenderBare = {
      expr =
        map (textOfMatch { meta.key = "priority"; }) [
          "tcp"
          "redirect"
          { set = [ "udplite" ]; }
        ]
        ++ [
          (textOfMatch {
            payload = {
              protocol = "ether";
              field = "saddr";
            };
          } "tcp")
        ];
      expected = [
        "add rule inet t c meta priority == tcp\n"
        "add rule inet t c meta priority == redirect\n"
        "add rule inet t c meta priority == { udplite }\n"
        "add rule inet t c ether saddr == tcp\n"
      ];
    };

    # Text loads one as written for a key with a string value, which nft's
    # JSON parser rejects. It loads one in an operation, as the number.
    testConstantWordsOfStringKeys = {
      expr = [
        (textOfMatch { meta.key = "iifname"; } "tcp")
        (textOfMatch { ct.key = "helper"; } "tcp")
        (textOfMatch {
          "&" = [
            { meta.key = "iifname"; }
            "tcp"
          ];
        } { set = [ "tcp" ]; })
      ];
      expected = [
        "add rule inet t c meta iifname == \"tcp\"\n"
        "add rule inet t c ct helper == \"tcp\"\n"
        "add rule inet t c meta iifname & tcp == { tcp }\n"
      ];
    };

    # The declared types whose strings text quotes, and one it doesn't.
    testQuotesDeclaredTypeElements = {
      expr =
        map
          (
            type:
            toText {
              nftables = [
                {
                  add.map = {
                    family = "inet";
                    table = "t";
                    name = "m";
                    inherit type;
                    map = type;
                    elem = [
                      [
                        "010"
                        "0x10"
                      ]
                    ];
                  };
                }
              ];
            }
          )
          [
            "ether_addr"
            "iface_index"
            "ifname"
            "time"
            "uid"
            "gid"
          ];
      expected =
        map (type: "add map inet t m { type ${type} : ${type}; elements = { \"010\" : \"0x10\" }; }\n") [
          "ether_addr"
          "iface_index"
          "ifname"
          "time"
          "uid"
        ]
        ++ [ "add map inet t m { type gid : gid; elements = { 010 : 0x10 }; }\n" ];
    };

    testQuotesDeclaredTypeElementShapes = {
      expr = toText {
        nftables = [
          {
            add.set = {
              family = "inet";
              table = "t";
              name = "s";
              type = [
                "uid"
                "mark"
              ];
              elem = [
                {
                  concat = [
                    {
                      range = [
                        "010"
                        "020"
                      ];
                    }
                    "010"
                  ];
                }
                {
                  concat = [
                    {
                      prefix = {
                        addr = "010";
                        len = 8;
                      };
                    }
                    1
                  ];
                }
                {
                  concat = [
                    {
                      "|" = [
                        "010"
                        "020"
                      ];
                    }
                    1
                  ];
                }
                {
                  concat = [
                    "tcp"
                    1
                  ];
                }
              ];
            };
          }
        ];
      };
      expected = "add set inet t s { type uid . mark; elements = { \"010\"-\"020\" . 010, \"010\"/8 . 1, \"010\" | \"020\" . 1, tcp . 1 }; }\n";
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
    testRefusesUnsafeOperandAndPrefix = {
      expr =
        map
          (
            right:
            (builtins.tryEval (
              textOfMatch {
                meta.key = "iifkind";
              } right
            )).success
          )
          [
            {
              "|" = [
                "a"
                ''a"b''
              ];
            }
            {
              prefix = {
                addr = ''a"b'';
                len = 8;
              };
            }
          ];
      expected = [
        false
        false
      ];
    };
    # Bare, nft's text can't parse these words after `set`.
    testRefusesConstantMangleValue = {
      expr = toText (rawRule [
        {
          mangle = {
            key.ct.key = "mark";
            value = "tcp";
          };
        }
      ]);
      expectedError.msg = helpers.refusals.noTextSpelling "mangle value";
    };
    testRefusesConstantMangleOperand = {
      expr = toText (rawRule [
        {
          mangle = {
            key.meta.key = "mark";
            value."|" = [
              {
                "&" = [
                  { meta.key = "mark"; }
                  1
                ];
              }
              "redirect"
            ];
          };
        }
      ]);
      expectedError.msg = helpers.refusals.noTextSpelling "mangle value";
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
