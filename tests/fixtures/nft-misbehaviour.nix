/*
  "Still misbehaves" cases: forms nft accepts but loads as something other
  than they say. Each is a Known difference (ADR 0010) that the schema or
  the text renderer refuses, or that `dsl.ruleset` refuses to build from
  Table trees or commands. The probe (../helpers/probes/nft.nix) loads
  each raw `ruleset` through JSON, unvalidated, and runs `inspect`; the
  suite asserts that the output is still `misbehaviour`, so a fixed nft
  fails it and the form can return.

  Each case has `name`, `knownDifference` (where it is documented),
  `ruleset`, `inspect` (a shell command), and `misbehaviour`. A case may
  add a `subject` ruleset, which the probe writes to the file named by
  `$subject` for `inspect` to load after `ruleset`. A case for a form that
  an older nft rejects sets `rejectedBefore` (a version) and `rejection`,
  the output expected on that nft instead. A case that a newer nft no
  longer misbehaves on, while an older supported one still does, sets
  `fixedFrom` (a version) and `fixed`, the output expected from that nft
  on.
*/
_:
let
  table = {
    family = "inet";
    name = "t";
  };

  /*
    The chain parser unpacks `type`, `hook`, and `prio` as one optional
    group, so a chain with only some of them (`placement`) loads as a
    regular chain that sees no packets. The parser reads `dev` and
    `policy` only in that group, so JSON drops them from a regular chain.
    The schema takes all three or none, and `dev` and `policy` only with
    them.
  */
  partialChainCase = name: placement: {
    inherit name;
    knownDifference = "docs/adr/0010-accept-what-nft-loads-as-written.md";
    ruleset.nftables = [
      {
        add.table = {
          family = "ip";
          name = "t";
        };
      }
      {
        add.chain = {
          family = "ip";
          table = "t";
          name = "c";
        }
        // placement;
      }
    ];
    inspect = "nft list chain ip t c";
    misbehaviour = "table ip t {\n\tchain c {\n\t}\n}\n";
  };

  /*
    nft's rule parser takes handle 0 as no handle, and the kernel deletes
    every rule in a chain for a delete without one, so `verb` with handle
    0 empties chain `c`. The schema requires a positive handle. `destroy`
    also requires an `expr`, which it ignores.
  */
  ruleHandleZeroCase = verb: {
    name = "${verb}-rule-handle-zero-deletes-every-rule";
    knownDifference = "docs/spec-coverage.md";
    ruleset.nftables =
      let
        rule = {
          add.rule = {
            family = "ip";
            table = "t";
            chain = "c";
            expr = [ { counter = null; } ];
          };
        };
      in
      [
        {
          add.table = {
            family = "ip";
            name = "t";
          };
        }
        {
          add.chain = {
            family = "ip";
            table = "t";
            name = "c";
          };
        }
        rule
        rule
      ];
    subject.nftables = [
      {
        ${verb}.rule = {
          family = "ip";
          table = "t";
          chain = "c";
          handle = 0;
          expr = [ ];
        };
      }
    ];
    inspect = ''
      nft -j -f "$subject"
      nft list chain ip t c
    '';
    misbehaviour = "table ip t {\n\tchain c {\n\t}\n}\n";
  };

  resetCounter = name: {
    reset.counter = {
      family = "ip";
      table = "t";
      inherit name;
    };
  };

  # Two seeded counters; `subject` (commands) runs against them in one
  # batch, and the listing shows which reset ran.
  resetCase =
    {
      name,
      subject,
      misbehaviour,
    }:
    {
      inherit name misbehaviour;
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          counter = name: packets: bytes: {
            add.counter = {
              family = "ip";
              table = "t";
              inherit name packets bytes;
            };
          };
        in
        [
          {
            add.table = {
              family = "ip";
              name = "t";
            };
          }
          (counter "first" 1 2)
          (counter "second" 3 4)
        ];
      subject.nftables = subject;
      inspect = ''
        nft -j -f "$subject" >/dev/null
        nft -j list counters \
          | jq -c '.nftables[] | select(.counter) | .counter
            | { name, packets, bytes }'
      '';
    };

  # A table holding a chain, a ct expectation, and a ct timeout.
  ctObjects.nftables = [
    { add.table = table; }
    {
      add.chain = {
        family = "inet";
        table = "t";
        name = "c";
      };
    }
    {
      add."ct expectation" = {
        family = "inet";
        table = "t";
        name = "ce";
        protocol = "tcp";
        dport = 21;
        timeout = 1000;
        size = 10;
        l3proto = "ip";
      };
    }
    {
      add."ct timeout" = {
        family = "inet";
        table = "t";
        name = "cto";
        protocol = "tcp";
        l3proto = "ip";
        policy.established = 100;
      };
    }
  ];

  # One `verb` command naming the object `name` of `kind` in table t.
  command = verb: kind: name: {
    nftables = [
      {
        ${verb}.${kind} = {
          family = "inet";
          table = "t";
          inherit name;
        };
      }
    ];
  };

  /*
    Loads `$subject` through JSON, then prints its exit status and nft's
    error, BUG, and assertion lines, without their version-specific source
    locations. The braces keep bash's own report of an abort out of the
    output.
  */
  loadSubject = ''
    status=0
    { nft -j -f "$subject" > subject.out 2>&1 || status=$?; } 2>/dev/null
    echo "exit status $status"
    grep -o -e 'Error: .*' -e 'BUG: .*' -e '[a-z_]*: Assertion .* failed' \
      subject.out || true
  '';

  /*
    A word that nft's lexer reads as a keyword where a name or value goes
    fails to parse in text, while JSON loads it, so text refuses it: an
    object name (lib/text/keywords.nix), a datatype, or a value to set.
    Checks the text line `text` with `nft -c`
    after `ruleset`, and prints its exit status and the token nft didn't
    expect, `token`; nftables 1.1.6 also lists the tokens it
    did.
  */
  keywordCase = name: token: ruleset: text: {
    inherit name ruleset;
    knownDifference = "docs/text-coverage.md";
    inspect = ''
      cat > subject.nft <<'EOF'
      ${text}
      EOF
      status=0
      nft -c -f subject.nft > subject.out 2>&1 || status=$?
      echo "exit status $status"
      grep -m 1 -o 'Error: syntax error, unexpected [^,]*' subject.out || true
    '';
    misbehaviour = "exit status 1\nError: syntax error, unexpected ${token}\n";
  };

  ipTable.nftables = [
    {
      add.table = {
        family = "ip";
        name = "t";
      };
    }
  ];

  # `ipTable` with a set `s` of datatype `type`.
  ipTableWithSet = type: {
    nftables = ipTable.nftables ++ [
      {
        add.set = {
          family = "ip";
          table = "t";
          name = "s";
          inherit type;
        };
      }
    ];
  };

  ipChain.add.chain = {
    family = "ip";
    table = "t";
    name = "c";
  };

  # `ipTable` with a chain `c`, which holds the rule `expr`.
  ipTableWithRule = expr: {
    nftables = ipTable.nftables ++ [
      ipChain
      {
        add.rule = {
          family = "ip";
          table = "t";
          chain = "c";
          inherit expr;
        };
      }
    ];
  };

  /*
    A word that nft's lexer reads as a keyword where a value goes, and that
    loads as other syntax: an assignment or a selector. nft's JSON parser
    rejects each of these words there, so text refuses them. Loads the rule
    `text` with `nft`, and prints the rule it lists.
  */
  keywordLoadsCase = name: text: listed: {
    inherit name;
    knownDifference = "docs/text-coverage.md";
    ruleset.nftables = ipTable.nftables ++ [
      {
        add.map = {
          family = "ip";
          table = "t";
          name = "m";
          type = "mark";
          map = "mark";
          size = 8;
          flags = [ "dynamic" ];
        };
      }
      ipChain
    ];
    inspect = ''
      nft 'add rule ip t c ${text}'
      nft list chain ip t c | sed -n 's/^\t\t//p'
    '';
    misbehaviour = "${listed}\n";
  };

  # For delete, list, and destroy, the JSON object-command path passes the
  # kernel object number as nft's command object type: a ct expectation (9)
  # is a table and a ct timeout (7) a chain.
  objectNumberCase = verb: kind: name: description: {
    name = "${verb}-${description}";
    knownDifference = "docs/spec-coverage.md";
    ruleset = ctObjects;
    subject = command verb kind name;
  };

  # A netdev table holding a tunnel; the kernel supports tunnels only in
  # netdev. Its ports differ, so a swapped or dropped port shows in the
  # listing.
  tunnelObjects.nftables = [
    {
      add.table = {
        family = "netdev";
        name = "t";
      };
    }
    {
      add.tunnel = {
        family = "netdev";
        table = "t";
        name = "tun";
        id = 10;
        "src-ipv4" = "192.0.2.1";
        "dst-ipv4" = "192.0.2.2";
        sport = 1111;
        dport = 2222;
        tos = 0;
        ttl = 64;
      };
    }
  ];

  # A tunnel (6) is nft's rules object type, which delete, list, and
  # destroy evaluation doesn't expect, so nft aborts.
  tunnelCommandCase = verb: evaluation: {
    name = "${verb}-tunnel-aborts";
    knownDifference = "docs/spec-coverage.md";
    ruleset = tunnelObjects;
    subject.nftables = [
      {
        ${verb}.tunnel = {
          family = "netdev";
          table = "t";
          name = "tun";
        };
      }
    ];
    inspect = loadSubject;
    misbehaviour = "exit status 134\nBUG: invalid command object type 6\n${evaluation}: Assertion `0' failed\n";
  };

  # nft 1.1.7's delete evaluation falls through from the ct count case to
  # its BUG(); destroy evaluates as delete. 1.1.6 has no ct count object.
  ctCountCase = verb: {
    name = "${verb}-ct-count-aborts";
    knownDifference = "docs/spec-coverage.md";
    ruleset.nftables = [ { add.table = table; } ];
    subject = command verb "ct count" "cc";
    inspect = loadSubject;
    misbehaviour = "exit status 134\nBUG: invalid command object type 39\ncmd_evaluate_delete: Assertion `0' failed\n";
    rejectedBefore = "1.1.7";
    rejection = "exit status 1\nError: Unknown object passed to add command.\nError: Parsing command array at index 0 failed.\n";
  };
in
{
  cases = [
    # An element outside a set, as a match's right side: nftables 1.1.6
    # aborts, and 1.1.7 rejects it. The schema rejects it.
    {
      name = "match-right-element-aborts";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables = [
        { add.table = table; }
        {
          add.chain = table // {
            table = "t";
            name = "c";
          };
        }
      ];
      subject.nftables = [
        {
          add.rule = {
            family = "inet";
            table = "t";
            chain = "c";
            expr = [
              {
                match = {
                  op = "==";
                  left.payload = {
                    protocol = "tcp";
                    field = "dport";
                  };
                  right.elem.val = 22;
                };
              }
            ];
          };
        }
      ];
      inspect = loadSubject;
      misbehaviour = "exit status 134\nBUG: invalid expression type set element\nexpr_evaluate_relational: Assertion `0' failed\n";
      fixedFrom = "1.1.7";
      fixed = "exit status 1\nError: Right hand side of relational expression (==) must be constant\n";
    }
    (keywordCase "keyword-map-name-fails-in-text" "fwd" ipTable
      "add map ip t fwd { type inet_service : ipv4_addr; }"
    )
    (keywordCase "counter-keyword-counter-name-fails-in-text" "packets" ipTable
      "add counter ip t packets"
    )
    (keywordCase "at-keyword-set-reference-fails-in-text" "ll" {
      nftables = ipTable.nftables ++ [
        {
          add.chain = {
            family = "ip";
            table = "t";
            name = "c";
          };
        }
        {
          add.set = {
            family = "ip";
            table = "t";
            name = "ll";
            type = "ipv4_addr";
          };
        }
      ];
    } "add rule ip t c ip saddr @ll")
    (keywordCase "day-datatype-fails-in-text" "day" (ipTableWithSet "day")
      "add set ip t s { type day; }"
    )
    (keywordCase "hour-datatype-fails-in-text" "hour" (ipTableWithSet "hour")
      "add set ip t s { type hour; }"
    )
    (keywordCase "constant-mark-value-fails-in-text" "newline" (ipTableWithRule [
      {
        mangle = {
          key.meta.key = "mark";
          value = "tcp";
        };
      }
    ]) "add rule ip t c meta mark set tcp")
    (keywordLoadsCase "set-flag-loads-as-assignment-in-text" "ct mark set meta mark counter accept"
      "ct mark set meta mark counter packets 0 bytes 0 accept"
    )
    (keywordLoadsCase "keyword-mark-value-loads-as-selector-in-text" "meta mark set skuid"
      "meta mark set meta skuid"
    )
    (keywordLoadsCase "secpath-mark-value-loads-as-selector-in-text" "meta mark set secpath"
      "meta mark set meta ipsec"
    )
    (keywordLoadsCase "keyword-element-loads-as-selector-in-text" "add @m { skuid : cgroup }"
      "add @m { meta skuid : meta cgroup }"
    )
    (keywordLoadsCase "keyword-vmap-key-loads-as-selector-in-text" "skuid vmap { 1 : accept }"
      "meta skuid vmap { 1 : accept }"
    )
    /*
      nft's text reads a leading 0 as octal and `0x` as hexadecimal, while
      its JSON parser takes no string in an integer field, so text refuses
      such a string there. The timeout is what `10m` and the `s` that text
      writes after it would make: nft reads it as milliseconds, as written.
    */
    {
      name = "integer-strings-misread-in-text";
      knownDifference = "docs/text-coverage.md";
      ruleset = ipTable;
      inspect = ''
        cat > subject.nft <<'EOF'
        add set ip t s { type ipv4_addr; size 0x10; timeout 10ms; }
        add chain ip t c
        add rule ip t c ip saddr 10.0.0.0/024
        EOF
        nft -f subject.nft
        nft list ruleset | grep -o -E 'size [0-9]+|timeout .*|ip saddr .*'
      '';
      misbehaviour = "size 16\ntimeout 10ms\nip saddr 10.0.0.0/20\n";
    }
    /*
      nft assigns an integer to a narrower field without a check, so a
      larger value loads as its low bits, and multiplies an amount by its
      unit, and seconds into milliseconds, past the field's width. The
      schema rejects each value (lib/integer-ranges.nix). Each one here is
      the field's width, times a unit where it has one, and the small
      number that loads.
    */
    {
      name = "wide-integers-truncated";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          inTable = {
            family = "ip";
            table = "t";
          };
          add = kind: name: body: { add.${kind} = inTable // { inherit name; } // body; };
          rule = expr: {
            add.rule = inTable // {
              chain = "c";
              inherit expr;
            };
          };
          setMark = value: {
            mangle = {
              key.meta.key = "mark";
              inherit value;
            };
          };
          matches = left: {
            match = {
              op = "==";
              inherit left;
              right = 5;
            };
          };
        in
        ipTable.nftables
        ++ [
          (add "chain" "c" { })
          (add "chain" "base" {
            type = "filter";
            hook = "input";
            prio = 4294967301;
          })
          (add "set" "size" {
            type = "ipv4_addr";
            size = 4294967301;
          })
          # The kernel doubles an interval set's size.
          (add "set" "intervals" {
            type = "ipv4_addr";
            flags = [ "interval" ];
            size = 2147483653;
          })
          (add "set" "times" {
            type = "ipv4_addr";
            flags = [ "timeout" ];
            # 2^64 and 2^32 milliseconds, and some seconds.
            timeout = 18446744073709611;
            "gc-interval" = 4295027;
          })
          (add "set" "elements" {
            type = "ipv4_addr";
            flags = [ "timeout" ];
            elem = [
              {
                elem = {
                  val = "192.0.2.1";
                  timeout = 18446744073709611;
                };
              }
            ];
          })
          (add "flowtable" "f" {
            hook = "ingress";
            prio = 4294967301;
          })
          (add "ct expectation" "ce" {
            l3proto = "ip";
            protocol = "tcp";
            dport = 21;
            timeout = 4294968296;
            size = 261;
          })
          # 2^31 seconds are a multiple of 2^32 ticks at any even tick rate.
          (add "ct timeout" "cto" {
            l3proto = "ip";
            protocol = "tcp";
            policy.established = 2147483653;
          })
          (add "synproxy" "sp" {
            mss = 70000;
            wscale = 300;
          })
          (add "limit" "l" {
            rate = 17592186044421;
            rate_unit = "mbytes";
            per = "second";
            burst = 4101;
            burst_unit = "mbytes";
          })
          (rule [
            {
              "ct count" = {
                val = 4294967301;
                inv = true;
              };
            }
          ])
          (rule [
            {
              quota = {
                val = 17592186044421;
                val_unit = "mbytes";
                used = 17592186044417;
                used_unit = "mbytes";
              };
            }
          ])
          (rule [
            {
              limit = {
                rate = 1;
                per = "second";
                burst = 4294967301;
              };
            }
          ])
          (rule [
            {
              limit = {
                rate = 1;
                rate_unit = "mbytes";
                per = "second";
                burst = 4101;
                burst_unit = "mbytes";
              };
            }
          ])
          (rule [
            {
              log = {
                group = 65541;
                snaplen = 4294967301;
                "queue-threshold" = 65541;
              };
            }
          ])
          (rule [
            {
              synproxy = {
                mss = 70000;
                wscale = 300;
              };
            }
          ])
          (rule [
            (setMark {
              numgen = {
                mode = "inc";
                mod = 4294967301;
                offset = 4294967301;
              };
            })
          ])
          (rule [
            (setMark {
              jhash = {
                expr.payload = {
                  protocol = "ip";
                  field = "saddr";
                };
                mod = 4294967301;
                offset = 4294967301;
                seed = 4294967301;
              };
            })
          ])
          # The offset of the TCP destination port, and of maxseg's size.
          (rule [
            (matches {
              payload = {
                base = "th";
                offset = 4294967312;
                len = 4294967312;
              };
            })
          ])
          (rule [
            (matches {
              "tcp option" = {
                base = 2;
                offset = 65552;
                len = 4294967312;
              };
            })
          ])
        ];
      inspect = ''
        nft -j list ruleset | jq -c '.nftables[]
          | select(.metainfo or .table | not) | .[]
          | .expr[0] // del(.family, .table, .handle, .type, .flags,
              .protocol, .l3proto, .elem[]?.elem.expires)'
      '';
      misbehaviour = ''
        {"name":"c"}
        {"name":"base","hook":"input","prio":5,"policy":"accept"}
        {"name":"ce","dport":21,"timeout":1000,"size":5}
        {"name":"cto","policy":{"established":5}}
        {"name":"sp","mss":4464,"wscale":44}
        {"name":"l","rate":5,"per":"second","rate_unit":"mbytes","burst":5,"burst_unit":"mbytes"}
        {"name":"size","size":5}
        {"name":"intervals","size":5}
        {"name":"times","timeout":59,"gc-interval":59}
        {"name":"elements","elem":[{"elem":{"val":"192.0.2.1","timeout":59}}]}
        {"name":"f","hook":"ingress","prio":5}
        {"ct count":{"val":5,"inv":true}}
        {"quota":{"val":5,"val_unit":"mbytes","used":1,"used_unit":"mbytes"}}
        {"limit":{"rate":1,"burst":5,"per":"second"}}
        {"limit":{"rate":1,"burst":5,"per":"second","rate_unit":"mbytes","burst_unit":"mbytes"}}
        {"log":{"group":5,"snaplen":5,"queue-threshold":5}}
        {"synproxy":{"mss":4464,"wscale":44}}
        {"mangle":{"key":{"meta":{"key":"mark"}},"value":{"numgen":{"mode":"inc","mod":5,"offset":5}}}}
        {"mangle":{"key":{"meta":{"key":"mark"}},"value":{"jhash":{"mod":5,"seed":5,"offset":5,"expr":{"payload":{"protocol":"ip","field":"saddr"}}}}}}
        {"match":{"op":"==","left":{"payload":{"protocol":"th","field":"dport"}},"right":5}}
        {"match":{"op":"==","left":{"tcp option":{"name":"maxseg","field":"size"}},"right":5}}
      '';
    }
    /*
      nft's text keeps 8 bits of the index in a routing header's address,
      so a wide one loads as another address. Its JSON parser rejects it,
      and the text renderer refuses it.
    */
    {
      name = "wide-address-index-wraps-in-text";
      knownDifference = "docs/text-coverage.md";
      ruleset.nftables = [
        {
          add.table = {
            family = "ip6";
            name = "t";
          };
        }
      ];
      inspect = ''
        echo 'add chain ip6 t c { srh sid[257] ::1; }' > subject.nft
        nft -f subject.nft
        nft list chain ip6 t c | grep -o 'srh .*'
      '';
      misbehaviour = "srh sid[1] ::1\n";
    }
    /*
      nftables 1.1.7's text takes a synproxy `wscale` of 0 to 14 only, in
      the statement and the object, while its JSON parser loads up to 255
      as written. 1.1.6's text loads it too. The text renderer refuses
      more than 14.
    */
    {
      name = "synproxy-wscale-above-14-fails-in-text";
      knownDifference = "docs/text-coverage.md";
      ruleset = ipTable;
      subject.nftables = [
        {
          add.synproxy = {
            family = "ip";
            table = "t";
            name = "json";
            mss = 1460;
            wscale = 255;
          };
        }
      ];
      inspect = ''
        nft -j -f "$subject"
        nft list synproxys | grep -o 'wscale [0-9]*'
        for text in 'add synproxy ip t s { mss 1460; wscale 15; }' \
          'add chain ip t c { synproxy mss 1460 wscale 15; }'; do
          echo "$text" > subject.nft
          status=0
          nft -c -f subject.nft > subject.out 2>&1 || status=$?
          echo "exit status $status"
          grep -o 'Error: .*' subject.out || true
        done
      '';
      misbehaviour = "wscale 255\nexit status 1\nError: wscale must be in range 0-14\nexit status 1\nError: wscale must be in range 0-14\n";
      rejectedBefore = "1.1.7";
      rejection = "wscale 255\nexit status 0\nexit status 0\n";
    }
    (partialChainCase "chain-hook-without-type" { hook = "input"; })
    (partialChainCase "chain-type-without-hook" { type = "filter"; })
    (partialChainCase "chain-prio-without-hook" { prio = 0; })
    (partialChainCase "chain-without-prio" {
      type = "filter";
      hook = "input";
    })
    (partialChainCase "chain-without-type" {
      hook = "input";
      prio = 0;
    })
    (partialChainCase "chain-without-hook" {
      type = "filter";
      prio = 0;
    })
    (partialChainCase "chain-policy-without-hook" { policy = "drop"; })
    (partialChainCase "chain-dev-without-hook" { dev = "lo"; })
    # The set parser never reads `comment`, so JSON loads a commented set
    # or map without it. nft lists the comment of one loaded through text,
    # so Read-back accepts it, input rejects it, and text refuses it.
    {
      name = "set-comment-ignored-on-json";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables = [
        {
          add.table = {
            family = "inet";
            name = "t";
          };
        }
        {
          add.set = {
            family = "inet";
            table = "t";
            name = "s";
            type = "ipv4_addr";
            comment = "a set";
          };
        }
        {
          add.map = {
            family = "inet";
            table = "t";
            name = "m";
            type = "ipv4_addr";
            map = "verdict";
            comment = "a map";
          };
        }
      ];
      inspect = "nft list table inet t";
      misbehaviour = "table inet t {\n\tset s {\n\t\ttype ipv4_addr\n\t}\n\n\tmap m {\n\t\ttype ipv4_addr : verdict\n\t}\n}\n";
    }
    # The element parser reads only `val`, `timeout`, `expires`, and
    # `comment`, so JSON drops element statements, both the keys nft lists
    # and a `stmt` list: set `c`'s seeded counters load as fresh ones, and
    # set `o`, which declares no statement, loads plain elements. Text
    # loads them, so input commands reject the listed keys, Read-back
    # accepts them, and text refuses them.
    {
      name = "element-statements-ignored-on-json";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          seededCounter = {
            packets = 1;
            bytes = 2;
          };
          set = name: body: {
            add.set = {
              family = "ip";
              table = "t";
              inherit name;
              type = "ipv4_addr";
            }
            // body;
          };
        in
        [
          {
            add.table = {
              family = "ip";
              name = "t";
            };
          }
          (set "c" {
            stmt = [ { counter = null; } ];
            elem = [
              {
                elem = {
                  val = "10.0.0.1";
                  counter = seededCounter;
                };
              }
              {
                elem = {
                  val = "10.0.0.2";
                  stmt = [ { counter = seededCounter; } ];
                };
              }
            ];
          })
          (set "o" {
            elem = [
              {
                elem = {
                  val = "10.0.0.3";
                  quota = {
                    val = 100;
                    val_unit = "bytes";
                  };
                };
              }
              {
                elem = {
                  val = "10.0.0.4";
                  limit = {
                    rate = 5;
                    per = "second";
                  };
                };
              }
              {
                elem = {
                  val = "10.0.0.5";
                  last.used = 1000;
                };
              }
              {
                elem = {
                  val = "10.0.0.6";
                  "ct count" = {
                    val = 3;
                    inv = true;
                  };
                };
              }
            ];
          })
        ];
      inspect = "nft list table ip t";
      misbehaviour = "table ip t {\n\tset c {\n\t\ttype ipv4_addr\n\t\tcounter\n\t\telements = { 10.0.0.1 counter packets 0 bytes 0,\n\t\t\t     10.0.0.2 counter packets 0 bytes 0 }\n\t}\n\n\tset o {\n\t\ttype ipv4_addr\n\t\telements = { 10.0.0.3, 10.0.0.4,\n\t\t\t     10.0.0.5, 10.0.0.6 }\n\t}\n}\n";
    }
    # nft sends the kernel only the `timeout` of a statement's element, so
    # a rule written with `expires` adds entries that never expire, or that
    # take the set's default timeout. It drops both lifetimes of an element
    # nested in that element too. The schema rejects each.
    {
      name = "statement-element-expires-dropped";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          source.payload = {
            protocol = "ip";
            field = "saddr";
          };
          expiring = val: {
            elem = {
              inherit val;
              expires = 30;
            };
          };
          timed = val: {
            elem = {
              inherit val;
              timeout = 30;
            };
          };
          addToSet = elem: {
            set = {
              op = "add";
              set = "@s";
              inherit elem;
            };
          };
          masked = element: {
            "&" = [
              element
              255
            ];
          };
          scope = {
            family = "ip";
            table = "t";
          };
          dynamic = {
            type = "ipv4_addr";
            size = 9;
            flags = [
              "timeout"
              "dynamic"
            ];
          };
          rule = statement: {
            add.rule = scope // {
              chain = "c";
              expr = [ statement ];
            };
          };
        in
        [
          {
            add.table = {
              family = "ip";
              name = "t";
            };
          }
          { add.set = scope // dynamic // { name = "s"; }; }
          {
            add.map =
              scope
              // dynamic
              // {
                name = "m";
                map = "mark";
              };
          }
          {
            add.chain = scope // {
              name = "c";
            };
          }
          (rule (addToSet (expiring source)))
          (rule (addToSet (masked (expiring source))))
          (rule (addToSet (masked (timed source))))
          (rule (addToSet {
            elem.val = expiring source;
          }))
          (rule (addToSet {
            elem.val = timed source;
          }))
          (rule {
            map = {
              op = "add";
              map = "@m";
              elem = expiring source;
              data = expiring 7;
            };
          })
          (rule {
            meter = {
              name = "mt";
              key = expiring source;
              stmt.counter = null;
            };
          })
        ];
      inspect = "nft list chain ip t c";
      misbehaviour = "table ip t {\n\tchain c {\n\t\tadd @s { ip saddr }\n\t\tadd @s { ip saddr & 0.0.0.255 }\n\t\tadd @s { ip saddr & 0.0.0.255 }\n\t\tadd @s { ip saddr }\n\t\tadd @s { ip saddr }\n\t\tadd @m { ip saddr : 0x00000007 }\n\t\tadd @mt { ip saddr counter }\n\t}\n}\n";
    }
    # nft takes an element's `timeout` of 0 as unset, in a set's elements
    # and in a statement, so the set's default applies. The schema takes a
    # positive one on input. The listing drops the time left, which varies.
    {
      name = "element-zero-timeout-takes-default";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          scope = {
            family = "ip";
            table = "t";
          };
        in
        [
          {
            add.table = {
              family = "ip";
              name = "t";
            };
          }
          {
            add.set = scope // {
              name = "s";
              type = "ipv4_addr";
              size = 9;
              flags = [
                "timeout"
                "dynamic"
              ];
              timeout = 3600;
              elem = [
                {
                  elem = {
                    val = "10.0.0.1";
                    timeout = 0;
                  };
                }
              ];
            };
          }
          {
            add.chain = scope // {
              name = "c";
            };
          }
          {
            add.rule = scope // {
              chain = "c";
              expr = [
                {
                  set = {
                    op = "add";
                    set = "@s";
                    elem.elem = {
                      val.payload = {
                        protocol = "ip";
                        field = "saddr";
                      };
                      timeout = 0;
                    };
                  };
                }
              ];
            };
          }
        ];
      inspect = ''
        nft -j list table ip t \
          | jq -c '.nftables[] | (.set.elem // empty | .[].elem
            | { val, timeout, expiresByDefault: (.expires > 60) }),
            (.rule.expr // empty | .[].set.elem)'
      '';
      misbehaviour = ''
        {"val":"10.0.0.1","timeout":null,"expiresByDefault":true}
        {"payload":{"protocol":"ip","field":"saddr"}}
      '';
    }
    /*
      nft 1.1.6's JSON parser ignores a handle on `add rule`, so the rule
      lands at the end of the chain instead of after rule 3. nft 1.1.7, like
      text, places it after rule 3. The schema rejects the handle while a
      supported nft ignores it, and text refuses it.
    */
    {
      name = "add-rule-handle-ignored-on-json";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          rule = comment: {
            add.rule = {
              family = "inet";
              table = "t";
              chain = "c";
              expr = [ { accept = null; } ];
              inherit comment;
            };
          };
        in
        [
          { add.table = table; }
          {
            add.chain = {
              family = "inet";
              table = "t";
              name = "c";
            };
          }
          (rule "handle 2")
          (rule "handle 3")
          (rule "handle 4")
        ];
      subject.nftables = [
        {
          add.rule = {
            family = "inet";
            table = "t";
            chain = "c";
            handle = 3;
            expr = [ { accept = null; } ];
            comment = "added";
          };
        }
      ];
      inspect = ''
        nft -j -f "$subject"
        nft -j list chain inet t c \
          | jq -c '[.nftables[] | select(.rule) | .rule.comment]'
      '';
      misbehaviour = ''
        ["handle 2","handle 3","handle 4","added"]
      '';
      fixedFrom = "1.1.7";
      fixed = ''
        ["handle 2","handle 3","added","handle 4"]
      '';
    }
    /*
      nft's JSON parser ignores a handle on `add` and `create`: each object
      loads with the handle the kernel assigns, not the 1000 it was given.
      Text has no spelling for one, so JSON and text disagreed about it.
      The add and create bodies reject a handle, which appears in Read-back
      (ADR 0009). The `add rule` case above covers rules.
    */
    {
      name = "add-handle-ignored";
      knownDifference = "docs/adr/0010-accept-what-nft-loads-as-written.md";
      ruleset.nftables =
        let
          handle = 1000;
          object = kind: body: {
            add.${kind} = {
              family = "inet";
              table = "t";
              inherit handle;
            }
            // body;
          };
        in
        [
          {
            add.table = table // {
              inherit handle;
            };
          }
          (object "chain" { name = "c"; })
          (object "set" {
            name = "s";
            type = "ipv4_addr";
          })
          (object "counter" { name = "k"; })
          (object "flowtable" {
            name = "f";
            hook = "ingress";
            prio = 0;
          })
          {
            create.quota = {
              family = "inet";
              table = "t";
              name = "q";
              inherit handle;
            };
          }
        ];
      inspect = ''
        nft -j list ruleset \
          | jq -r '.nftables[] | to_entries[] | select(.key != "metainfo")
            | (if .value.handle == 1000 then "kept" else "ignored" end)
              as $handle
            | "\(.key) handle \($handle)"'
      '';
      misbehaviour = ''
        table handle ignored
        chain handle ignored
        counter handle ignored
        quota handle ignored
        set handle ignored
        flowtable handle ignored
      '';
    }
    /*
      nft's JSON parser takes a number where a stateful object Reference
      names its object, and loads it as the object named by the number's
      digits: `{ "ct helper" = 5; }` references the helper named "5". The
      schema takes a name, such as "5", or a map. A secmark Reference loads
      the same way, but a secmark object needs SELinux, so the case leaves
      it out.
    */
    {
      name = "number-reference-loads-as-name";
      knownDifference = "docs/adr/0010-accept-what-nft-loads-as-written.md";
      ruleset.nftables =
        let
          object = kind: body: {
            add.${kind} = {
              family = "inet";
              table = "t";
              name = "5";
            }
            // body;
          };
          referenceRule = kind: {
            add.rule = {
              family = "inet";
              table = "t";
              chain = "c";
              expr = [ { ${kind} = 5; } ];
            };
          };
          kinds = [
            "ct helper"
            "ct timeout"
            "ct expectation"
            "synproxy"
          ];
        in
        [
          { add.table = table; }
          {
            add.chain = {
              family = "inet";
              table = "t";
              name = "c";
            };
          }
          (object "ct helper" {
            type = "ftp";
            protocol = "tcp";
          })
          (object "ct timeout" {
            protocol = "tcp";
            l3proto = "ip";
            policy.established = 100;
          })
          (object "ct expectation" {
            protocol = "tcp";
            dport = 21;
            timeout = 100;
            size = 10;
            l3proto = "ip";
          })
          (object "synproxy" {
            mss = 1460;
            wscale = 7;
          })
        ]
        ++ map referenceRule kinds;
      inspect = ''
        nft -j list chain inet t c \
          | jq -c '.nftables[] | select(.rule) | .rule.expr[]'
      '';
      misbehaviour = ''
        {"ct helper":"5"}
        {"ct timeout":"5"}
        {"ct expectation":"5"}
        {"synproxy":"5"}
      '';
    }
    # nft's JSON parser rejects a listed meter, which the schema accepts
    # as Read-back, and nft's text has no meter object, so text refuses
    # one. A JSON parser that loads one fails this case.
    {
      name = "listed-meter-rejected-on-json";
      knownDifference = "docs/text-coverage.md";
      ruleset.nftables = [ { add.table = table; } ];
      subject.nftables = [
        {
          meter = {
            family = "inet";
            table = "t";
            name = "m";
            handle = 2;
          };
        }
      ];
      inspect = loadSubject;
      misbehaviour = "exit status 1\nError: Unknown object passed to add command.\nError: Parsing command array at index 0 failed.\n";
    }

    # Deleting or destroying a ct expectation deletes its whole table, and
    # exits 0.
    (
      objectNumberCase "delete" "ct expectation" "ce" "ct-expectation-deletes-table"
      // {
        inspect = "${loadSubject}nft list tables";
        misbehaviour = "exit status 0\n";
      }
    )
    (
      objectNumberCase "destroy" "ct expectation" "ce" "ct-expectation-deletes-table"
      // {
        inspect = "${loadSubject}nft list tables";
        misbehaviour = "exit status 0\n";
      }
    )
    # Listing a ct expectation lists the whole table.
    (
      objectNumberCase "list" "ct expectation" "ce" "ct-expectation-lists-table"
      // {
        inspect = "nft -j -f \"$subject\" | jq -c '[.nftables[] | keys[0]]'";
        misbehaviour = ''
          ["metainfo","table","chain","ct expectation","ct timeout"]
        '';
      }
    )
    # Deleting a ct timeout fails, destroying one is reported unsupported,
    # and listing one aborts.
    (
      objectNumberCase "delete" "ct timeout" "cto" "ct-timeout-fails"
      // {
        inspect = loadSubject;
        misbehaviour = "exit status 1\nError: Could not process rule: Invalid argument\n";
      }
    )
    (
      objectNumberCase "destroy" "ct timeout" "cto" "ct-timeout-unsupported"
      // {
        inspect = loadSubject;
        misbehaviour = "exit status 1\nError: \"destroy\" command is not supported, perhaps kernel support is missing?\n";
      }
    )
    (
      objectNumberCase "list" "ct timeout" "cto" "ct-timeout-aborts"
      // {
        inspect = loadSubject;
        misbehaviour = "exit status 134\nchain_cache_find: Assertion `name' failed\n";
      }
    )
    (ctCountCase "delete")
    (ctCountCase "destroy")

    # The tunnel parser assigns `dport` to the tunnel's sport and leaves its
    # dport unset, so a tunnel loads with its destination port as source
    # port and no destination port.
    {
      name = "tunnel-dport-loads-as-sport";
      knownDifference = "docs/spec-coverage.md";
      ruleset = tunnelObjects;
      inspect = "nft -j list ruleset | jq -c '.nftables[] | select(.tunnel) | .tunnel | { sport, dport }'";
      misbehaviour = ''
        {"sport":2222,"dport":0}
      '';
    }
    (ruleHandleZeroCase "delete")
    (ruleHandleZeroCase "destroy")
    # The set parser returns before it reads `elem` on delete, so `delete
    # set` with elements deletes the whole set. A set's Selector takes no
    # elements; `delete element` deletes some.
    {
      name = "delete-set-elem-deletes-whole-set";
      knownDifference = "docs/adr/0010-accept-what-nft-loads-as-written.md";
      ruleset.nftables = [
        { add.table = table; }
        {
          add.set = {
            family = "inet";
            table = "t";
            name = "s";
            type = "ipv4_addr";
            elem = [
              "10.0.0.1"
              "10.0.0.2"
            ];
          };
        }
      ];
      subject.nftables = [
        {
          delete.set = {
            family = "inet";
            table = "t";
            name = "s";
            elem = [ "10.0.0.1" ];
          };
        }
      ];
      inspect = ''
        nft -j -f "$subject"
        nft list table inet t
      '';
      misbehaviour = "table inet t {\n}\n";
    }
    (tunnelCommandCase "delete" "cmd_evaluate_delete")
    (tunnelCommandCase "destroy" "cmd_evaluate_delete")
    (tunnelCommandCase "list" "cmd_evaluate_list")

    /*
      In one batch, nft runs a reset of a counter, quota, set, map, or rule
      only as the last command: here the first reset prints nothing,
      resets nothing, and nft exits 0. `types.ruleset` rejects a reset
      anywhere else.
    */
    (resetCase {
      name = "reset-runs-only-the-last";
      subject = [
        (resetCounter "first")
        (resetCounter "second")
      ];
      misbehaviour = ''
        {"name":"first","packets":1,"bytes":2}
        {"name":"second","packets":0,"bytes":0}
      '';
    })
    # Any command after the reset drops it, not only another reset.
    (resetCase {
      name = "reset-before-another-command-resets-nothing";
      subject = [
        (resetCounter "first")
        {
          add.table = {
            family = "ip";
            name = "x";
          };
        }
      ];
      misbehaviour = ''
        {"name":"first","packets":1,"bytes":2}
        {"name":"second","packets":3,"bytes":4}
      '';
    })
    /*
      The plural `reset` forms, which only a raw command reaches, behave
      the same.
      The subject's resets drop in one batch, each followed by another
      command, and the first listing shows the state unchanged. Each then
      runs in a batch of its own, and the second listing shows it reset.
    */
    {
      name = "reset-plural-before-another-command-resets-nothing";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables = [
        { add.table = table; }
        {
          add.counter = {
            family = "inet";
            table = "t";
            name = "n";
            packets = 1;
            bytes = 2;
          };
        }
        {
          add.quota = {
            family = "inet";
            table = "t";
            name = "q";
            bytes = 100;
            used = 50;
            inv = true;
          };
        }
        {
          add.chain = {
            family = "inet";
            table = "t";
            name = "c";
          };
        }
        {
          add.rule = {
            family = "inet";
            table = "t";
            chain = "c";
            expr = [
              {
                counter = {
                  packets = 3;
                  bytes = 4;
                };
              }
            ];
          };
        }
      ];
      subject.nftables =
        map
          (kind: {
            reset.${kind} = {
              family = "inet";
              table = "t";
            };
          })
          [
            "counters"
            "quotas"
            "rules"
          ]
        ++ [
          {
            add.table = {
              family = "inet";
              name = "x";
            };
          }
        ];
      inspect = ''
        state() {
          nft -j list table inet t | jq -c '[
            .nftables[]
            | (.counter // empty | .packets),
              (.quota // empty | .used),
              (.rule // empty | .expr[0].counter.packets)
          ]'
        }
        nft -j -f "$subject" >/dev/null
        state
        jq -c '.nftables[] | select(.reset) | { nftables: [ . ] }' "$subject" \
          | while read -r batch; do
              printf '%s' "$batch" | nft -j -f - >/dev/null
            done
        state
      '';
      misbehaviour = ''
        [1,50,3]
        [0,0,0]
      '';
    }
    /*
      nft loads one of two lifetimes of an element without an error: a set
      with auto-merge keeps the first element, so here the timeout is lost.
      In another set or a map the kernel decides. `dsl.ruleset` throws when
      two Table trees give an element both.
    */
    {
      name = "element-with-two-lifetimes-keeps-one";
      knownDifference = "docs/api.md";
      ruleset.nftables = [
        { add.table = table; }
        {
          add.set = {
            family = "inet";
            table = "t";
            name = "s";
            type = "ipv4_addr";
            flags = [
              "interval"
              "timeout"
            ];
            auto-merge = true;
            elem = [
              "10.0.0.1"
              {
                elem = {
                  val = "10.0.0.1";
                  timeout = 60;
                };
              }
            ];
          };
        }
      ];
      inspect = "nft list set inet t s";
      misbehaviour = "table inet t {\n\tset s {\n\t\ttype ipv4_addr\n\t\tflags interval,timeout\n\t\tauto-merge\n\t\telements = { 10.0.0.1 }\n\t}\n}\n";
    }
    /*
      The payload parser looks a field up among all of a protocol's
      templates, the `meta l4proto` dependency's included, so `ip l4proto`
      loads as the header bits at offset 0: `ip version` and `ip
      hdrlength`. The Field leaves cover only the fields nft loads as
      written (lib/schema/payload-fields.nix).
    */
    {
      name = "payload-l4proto-loads-header-field";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables = [
        { add.table = table; }
        {
          add.chain = {
            family = "inet";
            table = "t";
            name = "c";
          };
        }
        {
          add.rule = {
            family = "inet";
            table = "t";
            chain = "c";
            expr = [
              {
                match = {
                  op = "==";
                  left.payload = {
                    protocol = "ip";
                    field = "l4proto";
                  };
                  right = 6;
                };
              }
            ];
          };
        }
      ];
      inspect = "nft list chain inet t c";
      misbehaviour = "table inet t {\n\tchain c {\n\t\tip version 0 ip hdrlength 6\n\t}\n}\n";
    }
    # nft's JSON parser reads an extension header's `offset` only for a
    # field of rt0, so these matches load as if they had none. The schema
    # takes an `offset` only there.
    {
      name = "exthdr-offset-ignored";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          exthdrRule = exthdr: right: {
            add.rule = {
              family = "ip6";
              table = "t";
              chain = "c";
              expr = [
                {
                  match = {
                    op = "==";
                    left.exthdr = exthdr // {
                      offset = 1;
                    };
                    inherit right;
                  };
                }
              ];
            };
          };
        in
        [
          {
            add.table = {
              family = "ip6";
              name = "t";
            };
          }
          {
            add.chain = {
              family = "ip6";
              table = "t";
              name = "c";
            };
          }
          (exthdrRule {
            name = "srh";
            field = "sid[1]";
          } "2001:db8::1")
          (exthdrRule {
            name = "frag";
            field = "nexthdr";
          } 6)
          (exthdrRule { name = "frag"; } true)
        ];
      inspect = "nft list chain ip6 t c";
      misbehaviour = "table ip6 t {\n\tchain c {\n\t\tsrh sid[1] 2001:db8::1\n\t\tfrag nexthdr tcp\n\t\texthdr frag exists\n\t}\n}\n";
    }
    /*
      nft maps JSON `op = "in"` to OP_IMPLICIT, which emits a flag test
      `(left & flags) != 0` only for a bare key whose datatype has
      `bitmask_type` as its basetype when the right side is flags. For a
      non-bitmask key (`meta mark`), a `bitmask_type` field whose own
      basetype is `integer_type` (`comp flags`), a masked left side
      (`tcp flags & (syn | fin)`), or a set or range on the right, nft
      loads an exact comparison or set lookup instead. The schema rejects
      non-flag `in` matches (keeping raw `in` with a set or set reference
      and `meta hour` ranges), and `dsl.hasAnyFlag` refuses sets too.
    */
    {
      name = "in-match-loads-exact-comparison";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          tcpFlags.payload = {
            protocol = "tcp";
            field = "flags";
          };
          inRule = left: right: {
            add.rule = {
              family = "inet";
              table = "t";
              chain = "c";
              expr = [
                {
                  match = {
                    op = "in";
                    inherit left right;
                  };
                }
              ];
            };
          };
        in
        [
          { add.table = table; }
          {
            add.chain = {
              family = "inet";
              table = "t";
              name = "c";
            };
          }
          (inRule { meta.key = "mark"; } 2)
          (inRule {
            payload = {
              protocol = "comp";
              field = "flags";
            };
          } 2)
          (inRule
            {
              "&" = [
                tcpFlags
                {
                  "|" = [
                    "syn"
                    "fin"
                  ];
                }
              ];
            }
            [
              "syn"
              "fin"
            ]
          )
          (inRule tcpFlags {
            set = [
              "syn"
              "rst"
            ];
          })
          (inRule tcpFlags { set = [ "syn" ]; })
          (inRule tcpFlags {
            range = [
              "fin"
              "syn"
            ];
          })
        ];
      inspect = ''
        nft -j list chain inet t c \
          | jq -c '.nftables[] | select(.rule) | .rule.expr[]'
      '';
      misbehaviour = ''
        {"match":{"op":"==","left":{"meta":{"key":"mark"}},"right":2}}
        {"match":{"op":"==","left":{"payload":{"protocol":"comp","field":"flags"}},"right":2}}
        {"match":{"op":"==","left":{"&":[{"payload":{"protocol":"tcp","field":"flags"}},{"|":["fin","syn"]}]},"right":{"|":["fin","syn"]}}}
        {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"flags"}},"right":{"set":["syn","rst"]}}}
        {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"flags"}},"right":"syn"}}
        {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"flags"}},"right":{"range":["fin","syn"]}}}
      '';
    }
    /*
      nft stores an hour as seconds of the UTC day, so it subtracts the
      host's UTC offset from a clock time, modulo one day, and lists the
      hour with the offset added back. Only for a range does it correct
      the wrap past midnight, so an ordering comparison covers other
      hours than it says. The case loads `subject` at UTC+1 and at UTC-5
      (POSIX zones, which need no zone files) and lists it in UTC: local
      `< "08:00"` at UTC+1 is 23:00 to 07:00, and nft loads 00:00 to
      07:00. The last rule is the range to write instead, which nft
      corrects, less its two end seconds where it wraps.
    */
    {
      name = "ordered-meta-hour-wraps-at-utc-midnight";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables = [
        { add.table = table; }
        {
          add.chain = {
            family = "inet";
            table = "t";
            name = "c";
          };
        }
      ];
      subject.nftables =
        map
          (match: {
            add.rule = {
              family = "inet";
              table = "t";
              chain = "c";
              expr = [
                {
                  match = match // {
                    left.meta.key = "hour";
                  };
                }
              ];
            };
          })
          [
            {
              op = "<";
              right = "08:00";
            }
            {
              op = ">";
              right = "20:00";
            }
            {
              op = "<=";
              right = "06:00";
            }
            {
              op = ">=";
              right = "00:30";
            }
            {
              op = "==";
              right.range = [
                "00:00"
                "07:59:59"
              ];
            }
          ];
      inspect = ''
        for zone in CET-1 EST5; do
          echo "$zone"
          nft flush chain inet t c
          TZ=$zone nft -j -f "$subject"
          TZ=UTC0 nft list chain inet t c | grep hour | tr -d '\t'
        done
      '';
      misbehaviour = ''
        CET-1
        meta hour < "07:00"
        meta hour > "19:00"
        meta hour <= "05:00"
        meta hour >= "23:30"
        meta hour "23:00"-"06:59:59"
        EST5
        meta hour < "13:00"
        meta hour > "01:00"
        meta hour <= "11:00"
        meta hour >= "05:30"
        meta hour "05:00"-"12:59:59"
      '';
    }
    # Statement fields nft drops: a log's `snaplen` and `queue-threshold`
    # without a group, a reject's code without a type, and the part of a
    # TCP option to reset. The schema rejects each.
    {
      name = "statement-fields-ignored-on-json";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables = [
        { add.table = table; }
        {
          add.chain = {
            family = "inet";
            table = "t";
            name = "c";
          };
        }
      ]
      ++
        map
          (statement: {
            add.rule = {
              family = "inet";
              table = "t";
              chain = "c";
              expr = [ statement ];
            };
          })
          [
            { log.snaplen = 64; }
            {
              log = {
                prefix = "x";
                queue-threshold = 5;
              };
            }
            { reject.expr = "admin-prohibited"; }
            {
              reset."tcp option" = {
                name = "maxseg";
                field = "size";
              };
            }
            {
              reset."tcp option" = {
                base = 2;
                offset = 16;
                len = 16;
              };
            }
            { reset."tcp option".name = "sack1"; }
            { reset."tcp option".name = "sack2"; }
            { reset."tcp option".name = "sack3"; }
          ];
      inspect = ''
        nft -j list chain inet t c \
          | jq -c '.nftables[] | select(.rule) | .rule.expr[]'
      '';
      misbehaviour = ''
        {"log":null}
        {"log":{"prefix":"x"}}
        {"reject":{"type":"icmpx","expr":"port-unreachable"}}
        {"reset":{"tcp option":{"name":"maxseg"}}}
        {"reset":{"tcp option":{"name":"maxseg"}}}
        {"reset":{"tcp option":{"name":"sack"}}}
        {"reset":{"tcp option":{"name":"sack"}}}
        {"reset":{"tcp option":{"name":"sack"}}}
      '';
    }
    /*
      nft derives `interval` from a map's ranges. Given beside `concat`, or
      on a map to `addr . port` pairs, where nft adds `concat` itself, it
      is kept even without a range: src/netlink_linearize.c then loads the
      port's register as the end of an address range, and translates no
      port. The plain `concat` address shows it in the listing; nft can't
      list a map loaded so, and prints the rule without its dnat.
    */
    {
      name = "nat-interval-concat-loads-port-as-address";
      knownDifference = "docs/spec-coverage.md";
      ruleset.nftables =
        let
          dnatRule = body: {
            add.rule = {
              family = "ip";
              table = "t";
              chain = "c";
              expr = [
                {
                  match = {
                    op = "==";
                    left.meta.key = "l4proto";
                    right = "tcp";
                  };
                }
                {
                  dnat = {
                    family = "ip";
                  }
                  // body;
                }
              ];
            };
          };
          pair.concat = [
            "192.168.2.3"
            80
          ];
          pairMap.map = {
            key.payload = {
              protocol = "ip";
              field = "daddr";
            };
            data.set = [
              [
                "10.141.11.4"
                pair
              ]
            ];
          };
          both = [
            "concat"
            "interval"
          ];
        in
        [
          {
            add.table = {
              family = "ip";
              name = "t";
            };
          }
          {
            add.chain = {
              family = "ip";
              table = "t";
              name = "c";
              type = "nat";
              hook = "prerouting";
              prio = -100;
            };
          }
          (dnatRule {
            addr = pair;
            type_flags = "concat";
          })
          (dnatRule {
            addr = pair;
            type_flags = both;
          })
          (dnatRule {
            addr = pairMap;
            type_flags = both;
          })
          (dnatRule {
            addr = pairMap;
            type_flags = "interval";
          })
        ];
      inspect = ''
        nft -j list chain ip t c 2>/dev/null \
          | jq -c '.nftables[] | select(.rule) | .rule.expr[1:]'
      '';
      misbehaviour = ''
        [{"dnat":{"addr":"192.168.2.3","port":80}}]
        [{"dnat":{"addr":{"range":["192.168.2.3","0.0.0.80"]}}}]
        []
        []
      '';
    }
  ];
}
