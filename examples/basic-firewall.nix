{ nftlib }:

# A realistic inet-family firewall demonstrating: table/chain, named set of
# IPv4 prefixes, named map for port forwarding, SNAT+DNAT, reject with icmp
# code, and logging.
#
# Hand-written raw-attrset form — kept as a reference for users who prefer
# to bypass the DSL. For DSL-style authoring see
# examples/basic-firewall-dsl.nix.
let
  tableName = "main";

  match = lhs: op: rhs: {
    match = {
      left = lhs;
      right = rhs;
      inherit op;
    };
  };

  payload = protocol: field: { payload = { inherit field protocol; }; };
  meta = key: { meta = { inherit key; }; };
  prefix = addr: len: { prefix = { inherit addr len; }; };
in
{
  nftables = [
    {
      flush = {
        ruleset = null;
      };
    }

    {
      add = {
        table = {
          family = "inet";
          name = tableName;
        };
      };
    }

    # Named set of trusted IPv4 subnets
    {
      add = {
        set = {
          family = "inet";
          table = tableName;
          name = "trusted_v4";
          type = "ipv4_addr";
          flags = [ "interval" ];
          elem = [
            (prefix "10.0.0.0" 8)
            (prefix "192.168.0.0" 16)
          ];
        };
      };
    }

    # Dynamic sets for per-source SSH rate limiting; entries expire after
    # 1 minute. Once a set reaches `size`, new sources are refused until
    # old entries expire (spoofed SYNs or rotating IPv6 addresses can fill
    # it).
    {
      add = {
        set = {
          family = "inet";
          table = tableName;
          name = "ssh_limit_v4";
          type = "ipv4_addr";
          flags = [
            "dynamic"
            "timeout"
          ];
          timeout = 60;
          size = 65536;
        };
      };
    }

    {
      add = {
        set = {
          family = "inet";
          table = tableName;
          name = "ssh_limit_v6";
          type = "ipv6_addr";
          flags = [
            "dynamic"
            "timeout"
          ];
          timeout = 60;
          size = 65536;
        };
      };
    }

    # Named map: external-port → internal-port
    {
      add = {
        map = {
          family = "inet";
          table = tableName;
          name = "port_forward";
          type = "inet_service";
          map = "inet_service";
          elem = [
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
      };
    }

    # Input chain
    {
      add = {
        chain = {
          family = "inet";
          table = tableName;
          name = "input";
          type = "filter";
          hook = "input";
          prio = 0;
          policy = "drop";
        };
      };
    }

    # Loopback always allowed
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            (match (meta "iifname") "==" "lo")
            { accept = null; }
          ];
        };
      };
    }

    # Established connections bypass everything
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            (match
              {
                ct = {
                  key = "state";
                };
              }
              "=="
              {
                set = [
                  "established"
                  "related"
                ];
              }
            )
            { accept = null; }
          ];
        };
      };
    }

    # Essential IPv6 neighbour discovery (router solicitations on LAN)
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            (match (payload "icmpv6" "type") "==" {
              set = [
                "nd-neighbor-solicit"
                "nd-neighbor-advert"
                "nd-router-advert"
              ];
            })
            { accept = null; }
          ];
        };
      };
    }

    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            (match (meta "iifname") "==" "eth1")
            (match (payload "icmpv6" "type") "==" "nd-router-solicit")
            { accept = null; }
          ];
        };
      };
    }

    # Trusted subnets on the internal interface → accept
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            (match (meta "iifname") "==" "eth1")
            (match (payload "ip" "saddr") "==" "@trusted_v4")
            {
              counter = {
                packets = 0;
                bytes = 0;
              };
            }
            { accept = null; }
          ];
        };
      };
    }

    # Per-source rate-limited SSH (IPv4 and IPv6)
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            (match (payload "tcp" "dport") "==" 22)
            (match {
              ct = {
                key = "state";
              };
            } "in" "new")
            {
              set = {
                op = "update";
                elem = payload "ip" "saddr";
                set = "@ssh_limit_v4";
                stmt = [
                  {
                    limit = {
                      rate = 10;
                      per = "minute";
                      burst = 5;
                    };
                  }
                ];
              };
            }
            { accept = null; }
          ];
        };
      };
    }

    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            (match (payload "tcp" "dport") "==" 22)
            (match {
              ct = {
                key = "state";
              };
            } "in" "new")
            {
              set = {
                op = "update";
                elem = payload "ip6" "saddr";
                set = "@ssh_limit_v6";
                stmt = [
                  {
                    limit = {
                      rate = 10;
                      per = "minute";
                      burst = 5;
                    };
                  }
                ];
              };
            }
            { accept = null; }
          ];
        };
      };
    }

    # Rate-limit logging, then reject everything else with an icmp code
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            {
              limit = {
                rate = 5;
                per = "second";
                burst = 10;
              };
            }
            {
              log = {
                prefix = "DROPPED: ";
                level = "info";
              };
            }
          ];
        };
      };
    }

    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "input";
          expr = [
            {
              reject = {
                type = "icmpx";
                expr = "admin-prohibited";
              };
            }
          ];
        };
      };
    }

    # Forward chain
    {
      add = {
        chain = {
          family = "inet";
          table = tableName;
          name = "forward";
          type = "filter";
          hook = "forward";
          prio = 0;
          policy = "drop";
        };
      };
    }

    # Established connections bypass everything
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "forward";
          expr = [
            (match
              {
                ct = {
                  key = "state";
                };
              }
              "=="
              {
                set = [
                  "established"
                  "related"
                ];
              }
            )
            { accept = null; }
          ];
        };
      };
    }

    # Outbound traffic from the internal interface
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "forward";
          expr = [
            (match (meta "iifname") "==" "eth1")
            { accept = null; }
          ];
        };
      };
    }

    # Forwarded connections matched by DNAT
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "forward";
          expr = [
            (match {
              ct = {
                key = "status";
              };
            } "in" "dnat")
            { accept = null; }
          ];
        };
      };
    }

    # NAT chains
    {
      add = {
        chain = {
          family = "inet";
          table = tableName;
          name = "prerouting";
          type = "nat";
          hook = "prerouting";
          prio = -100;
          policy = "accept";
        };
      };
    }

    {
      add = {
        chain = {
          family = "inet";
          table = tableName;
          name = "postrouting";
          type = "nat";
          hook = "postrouting";
          prio = 100;
          policy = "accept";
        };
      };
    }

    # DNAT: forward external port → internal port via map lookup
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "prerouting";
          expr = [
            (match (payload "ip" "daddr") "==" "203.0.113.1")
            {
              dnat = {
                family = "ip";
                addr = "10.0.0.10";
                port = {
                  map = {
                    key = payload "tcp" "dport";
                    data = "@port_forward";
                  };
                };
              };
            }
          ];
        };
      };
    }

    # SNAT on egress
    {
      add = {
        rule = {
          family = "inet";
          table = tableName;
          chain = "postrouting";
          expr = [
            (match (meta "oifname") "==" "eth0")
            {
              snat = {
                family = "ip";
                addr = "203.0.113.1";
              };
            }
          ];
        };
      };
    }
  ];
}
