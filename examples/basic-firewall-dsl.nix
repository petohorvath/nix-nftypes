{ nftlib }:

# Realistic inet-family firewall written against the `dsl` layer.
# Demonstrates: path-based field access, top-level operators, statement
# builders (counter, log, reject), and the declarative table structure
# (no context threading, chains live under `chains.<name>`).
#
# Compare with `examples/basic-firewall.nix` for the hand-written raw-attrset
# equivalent, and `examples/home-router-dsl.nix` for a more comprehensive DSL
# showcase.

let
  inherit (nftlib.dsl)
    accept
    counter
    dnat
    eq
    flush
    hasAnyFlag
    inSet
    limit
    log
    reject
    ruleset
    setStmt
    snat
    table
    ;
  inherit (nftlib.dsl.fields)
    ct
    icmpv6
    ip
    ip6
    meta
    tcp
    ;
  inherit (nftlib.dsl.expr) map prefix;
in
ruleset [
  (flush.ruleset { })

  (table "inet" "main" {
    sets = {
      trusted_v4 = {
        type = "ipv4_addr";
        flags = [ "interval" ];
        elements = [
          (prefix "10.0.0.0" 8)
          (prefix "192.168.0.0" 16)
        ];
      };

      # Dynamic per-source SSH rate-limit sets; entries expire after 1 minute.
      # Once a set reaches `size`, new sources are refused until old entries
      # expire (spoofed SYNs or rotating IPv6 addresses can fill it).
      ssh_limit_v4 = {
        type = "ipv4_addr";
        flags = [
          "dynamic"
          "timeout"
        ];
        timeout = 60;
        size = 65536;
      };

      ssh_limit_v6 = {
        type = "ipv6_addr";
        flags = [
          "dynamic"
          "timeout"
        ];
        timeout = 60;
        size = 65536;
      };
    };

    maps.port_forward = {
      type = "inet_service";
      dataType = "inet_service";
      elements = [
        [
          80
          8080
        ]
        [
          443
          8443
        ]
      ];
    };

    chains = {
      input = {
        type = "filter";
        hook = "input";
        prio = 0;
        policy = "drop";
        rules = [
          # Loopback always allowed
          [
            (eq meta.iifname "lo")
            accept
          ]

          # Established connections bypass everything
          [
            (inSet ct.state [
              "established"
              "related"
            ])
            accept
          ]

          # Essential IPv6 neighbour discovery (router solicitations on LAN)
          [
            (inSet icmpv6.type [
              "nd-neighbor-solicit"
              "nd-neighbor-advert"
              "nd-router-advert"
            ])
            accept
          ]
          [
            (eq meta.iifname "eth1")
            (eq icmpv6.type "nd-router-solicit")
            accept
          ]

          # Trusted subnets on the internal interface → accept (with a counter)
          [
            (eq meta.iifname "eth1")
            (inSet ip.saddr "@trusted_v4")
            (counter {
              packets = 0;
              bytes = 0;
            })
            accept
          ]

          # Per-source rate-limited SSH (IPv4 and IPv6)
          [
            (eq tcp.dport 22)
            (hasAnyFlag ct.state "new")
            (setStmt {
              op = "update";
              element = ip.saddr;
              set = "@ssh_limit_v4";
              statements = [
                (limit {
                  rate = 10;
                  per = "minute";
                  burst = 5;
                })
              ];
            })
            accept
          ]
          [
            (eq tcp.dport 22)
            (hasAnyFlag ct.state "new")
            (setStmt {
              op = "update";
              element = ip6.saddr;
              set = "@ssh_limit_v6";
              statements = [
                (limit {
                  rate = 10;
                  per = "minute";
                  burst = 5;
                })
              ];
            })
            accept
          ]

          # Rate-limit logging, then reject everything else
          [
            (limit {
              rate = 5;
              per = "second";
              burst = 10;
            })
            (log {
              prefix = "DROPPED: ";
              level = "info";
            })
          ]
          [
            (reject {
              type = "icmpx";
              code = "admin-prohibited";
            })
          ]
        ];
      };

      forward = {
        type = "filter";
        hook = "forward";
        prio = 0;
        policy = "drop";
        rules = [
          # Established connections bypass everything
          [
            (inSet ct.state [
              "established"
              "related"
            ])
            accept
          ]

          # Outbound traffic from the internal interface
          [
            (eq meta.iifname "eth1")
            accept
          ]

          # Forwarded connections matched by DNAT
          [
            (hasAnyFlag ct.status "dnat")
            accept
          ]
        ];
      };

      prerouting = {
        type = "nat";
        hook = "prerouting";
        prio = -100;
        policy = "accept";
        rules = [
          # DNAT: forward external port → internal port via map lookup
          [
            (eq ip.daddr "203.0.113.1")
            (dnat {
              family = "ip";
              addr = "10.0.0.10";
              port = map tcp.dport "@port_forward";
            })
          ]
        ];
      };

      postrouting = {
        type = "nat";
        hook = "postrouting";
        prio = 100;
        policy = "accept";
        rules = [
          # SNAT on egress
          [
            (eq meta.oifname "eth0")
            (snat {
              family = "ip";
              addr = "203.0.113.1";
            })
          ]
        ];
      };
    };
  })
]
