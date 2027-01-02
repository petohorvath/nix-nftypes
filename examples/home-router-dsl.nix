{ nftlib }:

# Realistic home-router firewall demonstrating the `dsl` layer under load:
#
#   - Two tables in one atomic submission (inet filter + ip nat)
#   - Named sets with three flag combinations: interval, interval+timeout,
#     dynamic+timeout
#   - Named counters referenced from rules by name
#   - Named limit object referenced from rules by name
#   - Flowtable for the forwarding fast path, referenced by a `flow`
#     statement in the forward chain
#   - Verdict map dispatching input by interface to per-zone sub-chains
#   - Five base chains across both tables plus two regular sub-chains
#   - Concatenated-key port-forward map: (ext-ip, dport) → (int-ip, dport)
#   - Per-source SSH rate limiting, ICMP shaping, anti-bruteforce sets,
#     rate-limited logging
#
# Its JSON and text forms load the same ruleset, given interfaces eth0 and
# eth1. Compare with examples/basic-firewall-dsl.nix for the
# minimal version.

let
  inherit (nftlib.dsl)
    accept
    counter
    dnat
    drop
    eq
    flow
    flush
    hasAnyFlag
    inSet
    jump
    limit
    log
    masquerade
    reject
    ruleset
    setStmt
    table
    vmap
    ;
  inherit (nftlib.dsl.fields)
    ct
    icmpv6
    ip
    ip6
    meta
    tcp
    ;
  inherit (nftlib.dsl.expr)
    concat
    prefix
    ;

  mapLookup = nftlib.dsl.expr.map;
in
ruleset [
  (flush.ruleset { })

  # -------------------------------------------------------------------------
  # Filter table (inet family) — packet acceptance/rejection
  # -------------------------------------------------------------------------
  (table "inet" "firewall" {
    comment = "main packet filter";

    # Named sets ------------------------------------------------------------

    # Static list of trusted LAN subnets.
    sets = {
      trusted_lan = {
        type = "ipv4_addr";
        flags = [ "interval" ];
        elements = [
          (prefix "10.0.0.0" 8)
          (prefix "192.168.0.0" 16)
        ];
      };

      # Manually-populated blocklist with per-entry TTL.
      blocked_v4 = {
        type = "ipv4_addr";
        flags = [
          "interval"
          "timeout"
        ];
        timeout = 3600;
        elements = [ "198.51.100.7" ];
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

      # Dynamic sets populated by a `set` statement when a source exceeds the
      # SSH rate limit; entries expire automatically after 1 minute.
      ssh_bruteforce_v4 = {
        type = "ipv4_addr";
        flags = [
          "dynamic"
          "timeout"
        ];
        timeout = 60;
        size = 65536;
      };

      ssh_bruteforce_v6 = {
        type = "ipv6_addr";
        flags = [
          "dynamic"
          "timeout"
        ];
        timeout = 60;
        size = 65536;
      };
    };

    # Named counters -------------------------------------------------------

    counters.pkts_accepted = { };
    counters.pkts_dropped = { };

    # Named limit object (dedicated to ICMP shaping) -----------------------

    limits.icmp_rate = {
      rate = 5;
      per = "second";
      burst = 10;
    };

    # Flowtable for the forwarding fast path -------------------------------

    # Not `offload`: the text grammar reserves that word as a flowtable name.
    flowtables.fastpath = {
      hook = "ingress";
      prio = 0;
      dev = [
        "eth0"
        "eth1"
      ];
    };

    # Verdict map: iifname → per-zone sub-chain ---------------------------

    maps.iif_zone = {
      type = "ifname";
      dataType = "verdict";
      elements = [
        [
          "eth0"
          (jump "zone_wan")
        ]
        [
          "eth1"
          (jump "zone_lan")
        ]
      ];
    };

    # Chains ---------------------------------------------------------------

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

          # Hard-blocked source IPs (checked before established traffic so
          # newly blocked sources lose active sessions immediately)
          [
            (inSet ip.saddr "@blocked_v4")
            (counter.ref "pkts_dropped")
            drop
          ]

          # Established/related traffic. The kernel takes a `flow` statement
          # only in a forward chain.
          [
            (inSet ct.state [
              "established"
              "related"
            ])
            (counter.ref "pkts_accepted")
            accept
          ]

          # ICMP: rate-limited through its own limit object
          [
            (eq ip.protocol "icmp")
            (limit.ref "icmp_rate")
            accept
          ]

          # Essential IPv6 neighbour discovery (router solicitations live in
          # zone_lan so only LAN hosts can send them)
          [
            (inSet icmpv6.type [
              "nd-neighbor-solicit"
              "nd-neighbor-advert"
              "nd-router-advert"
            ])
            accept
          ]

          # Per-interface dispatch
          [ (vmap meta.iifname "@iif_zone") ]

          # Default: rate-limit logging, then reject
          [
            (limit {
              rate = 5;
              per = "second";
              burst = 10;
            })
            (log {
              prefix = "DROP-IN: ";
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

      zone_lan = {
        rules = [
          # IPv6 router solicitations from LAN hosts
          [
            (eq icmpv6.type "nd-router-solicit")
            accept
          ]
          # Trusted subnets → accept anything
          [
            (inSet ip.saddr "@trusted_lan")
            accept
          ]
          # SSH from LAN
          [
            (eq tcp.dport 22)
            accept
          ]
        ];
      };

      zone_wan = {
        rules = [
          # SSH bruteforce guard: rate-limit logging, then drop flagged sources
          [
            (eq tcp.dport 22)
            (inSet ip.saddr "@ssh_bruteforce_v4")
            (limit {
              rate = 5;
              per = "minute";
              burst = 5;
            })
            (log {
              prefix = "SSH-BF: ";
              level = "warn";
            })
          ]
          [
            (eq tcp.dport 22)
            (inSet ip.saddr "@ssh_bruteforce_v4")
            drop
          ]
          [
            (eq tcp.dport 22)
            (inSet ip6.saddr "@ssh_bruteforce_v6")
            (limit {
              rate = 5;
              per = "minute";
              burst = 5;
            })
            (log {
              prefix = "SSH-BF: ";
              level = "warn";
            })
          ]
          [
            (eq tcp.dport 22)
            (inSet ip6.saddr "@ssh_bruteforce_v6")
            drop
          ]

          # Per-source SSH rate limit (IPv4): accept within rate, otherwise
          # flag the source in @ssh_bruteforce_v4 and drop.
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
              op = "add";
              element = ip.saddr;
              set = "@ssh_bruteforce_v4";
            })
            drop
          ]

          # Per-source SSH rate limit (IPv6): accept within rate, otherwise
          # flag the source in @ssh_bruteforce_v6 and drop.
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
          [
            (eq tcp.dport 22)
            (hasAnyFlag ct.state "new")
            (setStmt {
              op = "add";
              element = ip6.saddr;
              set = "@ssh_bruteforce_v6";
            })
            drop
          ]

          # Public web
          [
            (inSet tcp.dport [
              80
              443
            ])
            accept
          ]
        ];
      };

      forward = {
        type = "filter";
        hook = "forward";
        prio = 0;
        policy = "drop";
        rules = [
          # Hard-blocked source IPs (checked before established traffic so
          # new and non-offloaded forwarded flows stop immediately; flows
          # already offloaded to @fastpath bypass this chain until evicted).
          [
            (inSet ip.saddr "@blocked_v4")
            (counter.ref "pkts_dropped")
            drop
          ]

          # Offload established flows to the flowtable fast path in its own
          # rule: `flow add` breaks out of its rule on packets it cannot
          # offload (such as TCP SYN-ACK or ICMP), so `accept` lives in the
          # next rule.
          [
            (inSet ct.state [
              "established"
              "related"
            ])
            (flow "fastpath")
          ]
          [
            (inSet ct.state [
              "established"
              "related"
            ])
            accept
          ]

          # Outbound from LAN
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

      output = {
        type = "filter";
        hook = "output";
        prio = 0;
        policy = "accept";
        rules = [ ];
      };
    };
  })

  # -------------------------------------------------------------------------
  # NAT table (ip family) — address translation
  # -------------------------------------------------------------------------
  (table "ip" "nat" {
    # Port-forward: (external addr, tcp dport) → (internal addr, dport)
    maps.port_forward = {
      type = [
        "ipv4_addr"
        "inet_service"
      ];
      dataType = [
        "ipv4_addr"
        "inet_service"
      ];
      flags = [ "interval" ];
      elements = [
        [
          (concat [
            "203.0.113.1"
            80
          ])
          (concat [
            "192.168.1.10"
            8080
          ])
        ]
        [
          (concat [
            "203.0.113.1"
            443
          ])
          (concat [
            "192.168.1.10"
            8443
          ])
        ]
      ];
    };

    chains.prerouting = {
      type = "nat";
      hook = "prerouting";
      prio = -100;
      policy = "accept";
      rules = [
        # DNAT any matching (daddr, dport) pair to the mapped internal host
        [
          (eq ip.protocol "tcp")
          (dnat {
            family = "ip";
            addr = mapLookup (concat [
              ip.daddr
              tcp.dport
            ]) "@port_forward";
          })
        ]
      ];
    };

    chains.postrouting = {
      type = "nat";
      hook = "postrouting";
      prio = 100;
      policy = "accept";
      rules = [
        # SNAT egress from all non-WAN interfaces
        [
          (eq meta.oifname "eth0")
          (masquerade { })
        ]
      ];
    };
  })
]
