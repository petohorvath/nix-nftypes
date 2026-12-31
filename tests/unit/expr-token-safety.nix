{
  helpers,
  internal,
  lib,
  nftlib,
  ...
}:

# Regression coverage for the bare-token injection class inside
# tagged expression bodies. Several expression kinds — payload,
# exthdr, ip/tcp/sctp option, ct — carry one or more `types.str`
# fields (protocol, field, name, key, …) that the text renderer
# interpolated bare into the surrounding clause:
#
#   tcp ${body.protocol} ${body.field}     payload
#   ip option ${body.name} ${body.field}   ipOption
#   sctp chunk ${body.name} ${body.field}  sctpChunk
#   ct ${body.key}                         ct
#
# A value like `"dport\nadd chain inet fw pwned { … }"` truncated the
# clause and dropped a fresh `add chain` into the rendered file,
# accepted by `nft -f` as a real chain at attacker-chosen priority.
#
# Renderer-level fix: a shared `safeToken` helper in
# lib/text/primitives.nix runs each value through the
# `nft-safe-scalar` predicate before interpolation. The JSON path is
# unaffected (libnftables receives literal bytes; the kernel rejects
# unknown protocol / field / key names at the syscall layer).
#
# The schema types a ct key as `ctKey`, so a table tree rejects a bad
# one before rendering; its surface is a Raw attrset, which reaches the
# renderer unvalidated (ADR 0003). Every `ctKey` renders, the keys whose
# name holds a space (`ip saddr`) included; any other key with a space is
# refused.

let
  inherit (nftlib) dsl;

  mkMatchRuleset =
    lhs:
    dsl.ruleset [
      (dsl.table "inet" "fw" {
        chains.input = {
          type = "filter";
          hook = "input";
          prio = 0;
          rules = [
            [
              (dsl.eq lhs 22)
              dsl.accept
            ]
          ];
        };
      })
    ];

  # A rule in inet fw input holding `statement`, then accept, as a Raw
  # attrset, which nothing validates.
  rawRule = statement: {
    nftables = [
      {
        add.rule = {
          family = "inet";
          table = "fw";
          chain = "input";
          expr = [
            statement
            { accept = null; }
          ];
        };
      }
    ];
  };

  surfaces = {
    payloadProtocol =
      bad:
      mkMatchRuleset {
        payload = {
          protocol = bad;
          field = "dport";
        };
      };
    payloadField =
      bad:
      mkMatchRuleset {
        payload = {
          protocol = "tcp";
          field = bad;
        };
      };
    payloadTunnelInner =
      bad:
      mkMatchRuleset {
        payload = {
          tunnel = "vxlan";
          protocol = bad;
          field = "dport";
        };
      };
    payloadTunnel =
      bad:
      mkMatchRuleset {
        payload = {
          tunnel = bad;
          protocol = "udp";
          field = "dport";
        };
      };
    exthdrName =
      bad:
      mkMatchRuleset {
        exthdr = {
          name = bad;
          field = "value";
        };
      };
    exthdrField =
      bad:
      mkMatchRuleset {
        exthdr = {
          name = "frag";
          field = bad;
        };
      };
    tcpOptionName =
      bad:
      mkMatchRuleset {
        "tcp option" = {
          name = bad;
          field = "size";
        };
      };
    tcpOptionField =
      bad:
      mkMatchRuleset {
        "tcp option" = {
          name = "maxseg";
          field = bad;
        };
      };
    ipOptionName =
      bad:
      mkMatchRuleset {
        "ip option" = {
          name = bad;
          field = "value";
        };
      };
    ipOptionField =
      bad:
      mkMatchRuleset {
        "ip option" = {
          name = "lsrr";
          field = bad;
        };
      };
    sctpChunkName =
      bad:
      mkMatchRuleset {
        "sctp chunk" = {
          name = bad;
          field = "type";
        };
      };
    sctpChunkField =
      bad:
      mkMatchRuleset {
        "sctp chunk" = {
          name = "data";
          field = bad;
        };
      };
    ctKey =
      bad:
      rawRule {
        match = {
          op = "==";
          left.ct.key = bad;
          right = 22;
        };
      };
  };

  # Field label each surface's renderer names in its refusal.
  fieldOf = {
    payloadProtocol = "payload protocol";
    payloadField = "payload field";
    payloadTunnelInner = "payload protocol";
    payloadTunnel = "payload tunnel";
    exthdrName = "exthdr name";
    exthdrField = "exthdr field";
    tcpOptionName = "tcp option name";
    tcpOptionField = "tcp option field";
    ipOptionName = "ip option name";
    ipOptionField = "ip option field";
    sctpChunkName = "sctp chunk name";
    sctpChunkField = "sctp chunk field";
    ctKey = "ct key";
  };

  refusal = helpers.refusals.bareToken;

  badInputs = {
    newline = "dport\nadd chain inet fw pwned { type filter hook input priority -10; policy accept; }";
    semicolon = "dport; add chain inet fw pwned;";
    brace = "dport}";
    quote = ''dport"'';
    backslash = ''dport\'';
    space = "dport extra";
    hash = "dport#";
    comma = "dport,extra";
    # nft's lexer splits it with no whitespace: `size>=0(mark)` as a tcp
    # option field loaded as a further match.
    clause = "dport>=0(mark)";
    operator = "dport|1";
    empty = "";
  };

  # Keys with a space that are not ct keys: the renderer writes only the
  # spaced keys of `types.ctKey`, as they are.
  ctKeyNearMisses = {
    doubleSpace = "ip  saddr";
    trailingSpace = "ip saddr ";
    tab = "ip\tsaddr";
    otherFamily = "ether saddr";
    injection = "ip saddr\nadd chain inet fw pwned { type filter hook input priority -10; policy accept; }";
  };

  ctKeyNearMissTests = lib.mapAttrs' (
    name: key:
    lib.nameValuePair "testRendererRejects_ctKey_${name}" {
      expr = nftlib.toText (surfaces.ctKey key);
      expectedError.msg = refusal "ct key";
    }
  ) ctKeyNearMisses;

  # Strings close to the ones that two renderers write without the
  # bare-token check: a match operator and an indexed exthdr field.
  nearMissTests =
    lib.mapAttrs'
      (
        name: op:
        lib.nameValuePair "testRendererRefuses_matchOperator_${name}" {
          expr = nftlib.toText (rawRule {
            match = {
              inherit op;
              left.ct.key = "mark";
              right = 22;
            };
          });
          expectedError.msg = refusal "match op";
        }
      )
      {
        clause = ">=0accept";
        doubled = "== ==";
        assignment = "=";
        newline = "==\n";
      }
    //
      lib.mapAttrs'
        (
          name: field:
          lib.nameValuePair "testRendererRefuses_indexedExthdrField_${name}" {
            expr = nftlib.toText (surfaces.exthdrField field);
            expectedError.msg = refusal "exthdr field";
          }
        )
        {
          clause = "sid[1](mark)>=0";
          noIndex = "sid[]";
          otherField = "tag[1]";
          newline = "sid[1]\n";
        };

  /*
    Words that are each one token, but that together start another clause:
    a protocol `counter` and a field `mark` load as a `counter` and a match
    on the mark, and a number or `exists` in a field's place completes the
    match, so that the value after it starts a statement.
  */
  wordTests =
    let
      matchOn =
        left:
        rawRule {
          match = {
            op = "==";
            inherit left;
            right = 22;
          };
        };
    in
    lib.mapAttrs'
      (
        name:
        { field, ruleset }:
        lib.nameValuePair "testRendererRefusesWord_${name}" {
          expr = nftlib.toText ruleset;
          expectedError.msg = helpers.refusals.unknownWord field;
        }
      )
      (
        lib.concatMapAttrs
          (
            surface: words:
            lib.listToAttrs (
              map (
                word:
                lib.nameValuePair "${surface}_${word}" {
                  field = fieldOf.${surface};
                  ruleset = surfaces.${surface} word;
                }
              ) words
            )
          )
          {
            payloadProtocol = [
              "counter"
              "mark"
            ];
            payloadTunnel = [ "mark" ];
            payloadTunnelInner = [ "set" ];
            payloadField = [
              "1"
              "counter"
              "exists"
            ];
            exthdrName = [
              "counter"
              "mark"
            ];
            exthdrField = [
              "1"
              "missing"
            ];
            tcpOptionField = [
              "1"
              "exists"
              "notrack"
            ];
            ipOptionField = [
              "1"
              "log"
              "missing"
            ];
            sctpChunkField = [
              "1"
              "exists"
              "last"
            ];
            ctKey = [ "count" ];
          }
        // {
          ctDirection = {
            field = "ct dir";
            ruleset = matchOn {
              ct = {
                dir = "mark";
                key = "zone";
              };
            };
          };
          rtFamily = {
            field = "rt family";
            ruleset = matchOn {
              rt = {
                family = "ipsec";
                key = "mtu";
              };
            };
          };
          matchOperator = {
            field = "match op";
            ruleset = rawRule {
              match = {
                op = "set";
                left.meta.key = "mark";
                right = 1;
              };
            };
          };
          matchLeft = {
            field = "match left";
            ruleset = matchOn "counter";
          };
          matchLeftElement = {
            field = "match left";
            ruleset = matchOn { elem.val = "log"; };
          };
          matchLeftMetaKey = {
            field = "match left";
            ruleset = matchOn "mark";
          };
          matchLeftSet = {
            field = "match left";
            ruleset = matchOn { set = [ 1 ]; };
          };
          matchLeftReference = {
            field = "match left";
            ruleset = matchOn "@s";
          };
          mangleKey = {
            field = "mangle key";
            ruleset = rawRule {
              mangle = {
                key = "counter";
                value = 1;
              };
            };
          };
          synproxyFlag = {
            field = "synproxy flags";
            ruleset = rawRule {
              synproxy = {
                mss = 1460;
                flags = [ "notrack" ];
              };
            };
          };
        }
      );

  # Every header name nft's text takes renders, the tunnel headers included,
  # and every field of an extension header or option.
  headerNameTests =
    let
      render =
        left:
        nftlib.toText (rawRule {
          match = {
            op = "==";
            inherit left;
            right = 22;
          };
        });
      evalsText = left: (builtins.tryEval (render left)).success;
      rendersAll = names: leftOf: textOf: {
        expr = lib.genAttrs names (name: render (leftOf name));
        expected = lib.genAttrs names (name: "add rule inet fw input ${textOf name} == 22 accept\n");
      };
    in
    {
      testAcceptsEveryPayloadProtocol =
        rendersAll
          (
            builtins.attrNames internal.payloadFieldsByProtocol
            ++ [
              "geneve"
              "gretap"
              "vxlan"
            ]
          )
          (protocol: {
            payload = {
              inherit protocol;
              field = "type";
            };
          })
          (protocol: "${protocol} type");
      testAcceptsEveryExthdrName =
        rendersAll
          [
            "dst"
            "frag"
            "hbh"
            "mh"
            "rt"
            "rt0"
            "rt2"
            "srh"
          ]
          (name: {
            exthdr = {
              inherit name;
              field = "nexthdr";
            };
          })
          (name: "${name} nexthdr");
      testAcceptsEveryPayloadField = {
        expr = lib.mapAttrs (
          protocol: map (field: evalsText { payload = { inherit protocol field; }; })
        ) internal.payloadFieldsByProtocol;
        expected = lib.mapAttrs (_: map (_: true)) internal.payloadFieldsByProtocol;
      };
      # The fields of nft's templates in src/exthdr.c, src/tcpopt.c,
      # src/ipopt.c and src/sctp_chunk.c, and the tunnels' in src/proto.c.
      testAcceptsEveryOptionField =
        let
          fieldsByTag = {
            exthdr = "addr checksum flags frag-off hdrlength id last-entry more-fragments nexthdr reserved reserved2 seg-left tag type";
            "tcp option" = "count kind left length right size subtype tsecr tsval";
            "ip option" = "addr length ptr type value";
            "sctp chunk" =
              "a-rwnd cum-tsn-ack flags init-tag initial-tsn length lowest-tsn new-cum-tsn num-dup-tsns num-gap-ack-blocks num-inbound-streams num-outbound-streams ppid seqno ssn stream tsn type";
          };
          nameOf = {
            exthdr = "frag";
            "tcp option" = "sack0";
            "ip option" = "rr";
            "sctp chunk" = "data";
          };
          results =
            resultOf: lib.mapAttrs (tag: fields: map (resultOf tag) (lib.splitString " " fields)) fieldsByTag;
        in
        {
          expr = results (
            tag: field:
            evalsText {
              ${tag} = {
                name = nameOf.${tag};
                inherit field;
              };
            }
          );
          expected = results (_: _: true);
        };
      # nft's JSON names the field `parameter-problem` and its text
      # `param-problem`; a Raw attrset may hold either.
      testAcceptsBothIcmpv6ParameterProblemSpellings =
        rendersAll [ "param-problem" "parameter-problem" ]
          (field: {
            payload = {
              protocol = "icmpv6";
              inherit field;
            };
          })
          (_: "icmpv6 param-problem");
      testAcceptsEveryCtDirection = rendersAll nftlib.enums.ctDirection (dir: {
        ct = {
          inherit dir;
          key = "bytes";
        };
      }) (dir: "ct ${dir} bytes");
      testAcceptsEverySynproxyFlag = {
        expr = nftlib.toText (rawRule {
          synproxy.flags = nftlib.enums.synproxyFlag;
        });
        expected = "add rule inet fw input synproxy ${lib.concatStringsSep " " nftlib.enums.synproxyFlag} accept\n";
      };
      testAcceptsTunnelField = rendersAll [ "geneve" "vxlan" ] (protocol: {
        payload = {
          inherit protocol;
          field = "vni";
        };
      }) (protocol: "${protocol} vni");
    };

  # Every `types.ctKey` value renders as nft writes it, so the schema and
  # the text renderer agree on the keys.
  testAcceptsEveryCtKey = {
    expr = lib.genAttrs nftlib.enums.ctKey (key: nftlib.toText (surfaces.ctKey key));
    expected = lib.genAttrs nftlib.enums.ctKey (key: "add rule inet fw input ct ${key} == 22 accept\n");
  };

  rejectionTests = lib.listToAttrs (
    lib.concatMap (
      surface:
      lib.mapAttrsToList (badName: badValue: {
        name = "testRendererRejects_${surface}_${badName}";
        value = {
          expr = nftlib.toText (surfaces.${surface} badValue);
          expectedError.msg = refusal fieldOf.${surface};
        };
      }) badInputs
    ) (builtins.attrNames surfaces)
  );

  # Pretty-mode smoke: pin the same render path through the
  # multi-line entry, covering both compact and pretty.
  prettyTests = {
    testPrettyRejects_payloadField_newline = {
      expr = nftlib.toTextPretty (surfaces.payloadField badInputs.newline);
      expectedError.msg = refusal "payload field";
    };
    testPrettyRejects_ctKey_newline = {
      expr = nftlib.toTextPretty (surfaces.ctKey badInputs.newline);
      expectedError.msg = refusal "ct key";
    };
  };

  # Clean values for every surface — proves the assert doesn't
  # false-positive on legitimate identifier-shaped tokens.
  acceptanceTests = {
    testAccepts_payload = {
      expr = builtins.isString (nftlib.toText (surfaces.payloadProtocol "tcp"));
      expected = true;
    };
    testAccepts_exthdr = {
      expr = builtins.isString (nftlib.toText (surfaces.exthdrName "frag"));
      expected = true;
    };
    # nft names a routing header's addresses with an index.
    testAccepts_indexedExthdrField = {
      expr = nftlib.toText (rawRule {
        match = {
          op = "==";
          left.exthdr = {
            name = "srh";
            field = "sid[1]";
          };
          right = "2001:db8::1";
        };
      });
      expected = "add rule inet fw input srh sid[1] == 2001:db8::1 accept\n";
    };
    # The schema's operators but `in`, which text leaves out, and nft's `!`,
    # which only a Raw attrset can hold.
    testAccepts_matchOperators =
      let
        operators = [ "!" ] ++ lib.remove "in" nftlib.enums.matchOperator;
      in
      {
        expr = lib.genAttrs operators (
          op:
          nftlib.toText (rawRule {
            match = {
              inherit op;
              left.ct.key = "mark";
              right = 22;
            };
          })
        );
        expected = lib.genAttrs operators (op: "add rule inet fw input ct mark ${op} 22 accept\n");
      };
    testAccepts_tcpOption = {
      expr = builtins.isString (nftlib.toText (surfaces.tcpOptionName "maxseg"));
      expected = true;
    };
    testAccepts_ipOption = {
      expr = builtins.isString (nftlib.toText (surfaces.ipOptionName "lsrr"));
      expected = true;
    };
    testAccepts_sctpChunk = {
      expr = builtins.isString (nftlib.toText (surfaces.sctpChunkName "data"));
      expected = true;
    };
    testAccepts_ctKey = {
      expr = builtins.isString (nftlib.toText (surfaces.ctKey "state"));
      expected = true;
    };
  };
in
rejectionTests
// prettyTests
// acceptanceTests
// ctKeyNearMissTests
// nearMissTests
// headerNameTests
// wordTests
// {
  inherit testAcceptsEveryCtKey;
}
