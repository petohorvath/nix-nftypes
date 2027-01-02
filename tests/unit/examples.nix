# Security and structural invariants for the shipped example firewalls and
# the API reference table example.
{
  fixtures,
  lib,
  nftlib,
  ...
}:
let
  inherit (import ../../lib/table-tree-marker.nix { }) isTableTree;

  clean = ruleset: builtins.fromJSON (nftlib.toJson ruleset);

  addObjectsOf =
    kind: ruleset:
    lib.pipe (clean ruleset).nftables [
      (builtins.filter (command: (command.add or { }) ? ${kind}))
      (map (command: command.add.${kind}))
    ];

  byName =
    objects:
    builtins.listToAttrs (
      map (object: {
        inherit (object) name;
        value = object;
      }) objects
    );

  rulesOfChain =
    chainName: ruleset:
    map (rule: rule.expr) (
      builtins.filter (rule: rule.chain == chainName) (addObjectsOf "rule" ruleset)
    );

  indexedRules =
    chainName: ruleset:
    lib.imap0 (index: statements: { inherit index statements; }) (rulesOfChain chainName ruleset);

  payloadExpr = protocol: field: {
    payload = {
      inherit field protocol;
    };
  };

  metaExpr = key: {
    meta = {
      inherit key;
    };
  };

  ctExpr = key: {
    ct = {
      inherit key;
    };
  };

  hasMatch =
    {
      left,
      op ? null,
      right,
    }:
    statements:
    builtins.any (
      statement:
      statement ? match
      && statement.match.left == left
      && (op == null || statement.match.op == op)
      && statement.match.right == right
    ) statements;

  isSshPort = hasMatch {
    left = payloadExpr "tcp" "dport";
    op = "==";
    right = 22;
  };

  matchesSshPort =
    statements:
    builtins.any (
      statement:
      statement ? match
      && statement.match.left == payloadExpr "tcp" "dport"
      && (
        statement.match.right == 22
        || (builtins.isAttrs statement.match.right && builtins.elem 22 (statement.match.right.set or [ ]))
      )
    ) statements;

  isNewState = hasMatch {
    left = ctExpr "state";
    op = "in";
    right = "new";
  };

  isEstablishedRelated =
    statements:
    builtins.any (
      statement:
      statement ? match
      && statement.match.left == ctExpr "state"
      && builtins.isAttrs statement.match.right
      && builtins.elem "established" (statement.match.right.set or [ ])
      && builtins.elem "related" (statement.match.right.set or [ ])
    ) statements;

  isInterface =
    name:
    hasMatch {
      left = metaExpr "iifname";
      op = "==";
      right = name;
    };

  isDnatStatus = hasMatch {
    left = ctExpr "status";
    op = "in";
    right = "dnat";
  };

  hasAccept = builtins.any (statement: statement ? accept);
  hasDrop = builtins.any (statement: statement ? drop);

  hasDynamicAddrSet =
    {
      protocol,
      ruleset,
      setName,
    }:
    let
      sets = byName (addObjectsOf "set" ruleset);
      set = sets.${setName} or null;
      expectedType = if protocol == "ip" then "ipv4_addr" else "ipv6_addr";
    in
    set != null && set.type == expectedType && builtins.elem "dynamic" (set.flags or [ ]);

  isExpectedForwardAccept =
    statements:
    (isEstablishedRelated statements && !(builtins.any (statement: statement ? flow) statements))
    || isInterface "eth1" statements
    || isDnatStatus statements;

  allForwardAcceptsAreExpected =
    ruleset:
    let
      acceptRules = builtins.filter hasAccept (rulesOfChain "forward" ruleset);
    in
    builtins.length acceptRules == 3 && builtins.all isExpectedForwardAccept acceptRules;

  hasInputDropPolicyAndFinalReject =
    ruleset:
    let
      input = (byName (addObjectsOf "chain" ruleset)).input or null;
      rules = rulesOfChain "input" ruleset;
      lastRule = lib.last rules;
    in
    input != null
    && input.type == "filter"
    && input.hook == "input"
    && input.policy == "drop"
    && rules != [ ]
    && builtins.any (statement: statement ? reject) lastRule
    && !(builtins.any (statement: statement ? limit || statement ? match) lastRule);

  hasIcmpv6NdAccept =
    {
      routerSolicitChain,
      routerSolicitNeedsEth1,
      ruleset,
    }:
    let
      inputRules = rulesOfChain "input" ruleset;
      ndTypes = [
        "nd-neighbor-solicit"
        "nd-neighbor-advert"
        "nd-router-advert"
      ];
      acceptsCoreNd = builtins.any (
        statements:
        hasAccept statements
        && builtins.any (
          statement:
          statement ? match
          && statement.match.left == payloadExpr "icmpv6" "type"
          && builtins.isAttrs statement.match.right
          && builtins.all (ndType: builtins.elem ndType (statement.match.right.set or [ ])) ndTypes
        ) statements
      ) inputRules;
      acceptsRouterSolicit = builtins.any (
        statements:
        hasAccept statements
        && hasMatch {
          left = payloadExpr "icmpv6" "type";
          op = "==";
          right = "nd-router-solicit";
        } statements
        && (!routerSolicitNeedsEth1 || isInterface "eth1" statements)
      ) (rulesOfChain routerSolicitChain ruleset);
    in
    acceptsCoreNd && acceptsRouterSolicit;

  # Every rule that contains a `log` statement must put a `limit` before it
  # and must not combine the rate-limited `log` with a terminating `reject`
  # or `drop` verdict (which would only fire when the log limit allows).
  logRulesAreRateLimitedApartFromVerdict =
    ruleset:
    let
      logRules = builtins.filter (rule: builtins.any (statement: statement ? log) rule.expr) (
        addObjectsOf "rule" ruleset
      );
      checkRule =
        rule:
        let
          statements = rule.expr;
          indexed = lib.imap0 (index: statement: { inherit index statement; }) statements;
          firstLimit = lib.findFirst (entry: entry.statement ? limit) null indexed;
          firstLog = lib.findFirst (entry: entry.statement ? log) null indexed;
          hasRejectOrDrop = builtins.any (statement: statement ? reject || statement ? drop) statements;
        in
        firstLimit != null && firstLog != null && firstLimit.index < firstLog.index && !hasRejectOrDrop;
    in
    logRules != [ ] && builtins.all checkRule logRules;

  normalizeFirewall =
    ruleset:
    let
      chains = byName (addObjectsOf "chain" ruleset);
      chainNames = builtins.attrNames chains;
    in
    {
      tables = byName (addObjectsOf "table" ruleset);
      sets = byName (addObjectsOf "set" ruleset);
      maps = byName (addObjectsOf "map" ruleset);
      inherit chains;
      rulesByChain = lib.genAttrs chainNames (name: rulesOfChain name ruleset);
    };

  isDynamicSshLimitRule =
    {
      protocol,
      setName,
    }:
    statements:
    isSshPort statements
    && isNewState statements
    && hasAccept statements
    && !(builtins.any (statement: statement ? limit) statements)
    && builtins.any (
      statement:
      statement ? set
      && statement.set.set == "@${setName}"
      && statement.set.elem == payloadExpr protocol "saddr"
      && builtins.any (inner: inner ? limit) (statement.set.stmt or [ ])
    ) statements;

  hasDynamicSshLimit =
    {
      chainName,
      protocol,
      ruleset,
      setName,
    }:
    hasDynamicAddrSet { inherit protocol ruleset setName; }
    && builtins.any (isDynamicSshLimitRule { inherit protocol setName; }) (
      rulesOfChain chainName ruleset
    );

  # Every SSH accept rule in `chainName` must be one of the per-source
  # dynamic-set rate-limit rules (no unconditional, global-limit, or
  # multi-port SSH accept).
  everySshAcceptIsPerSourceLimited =
    chainName: ruleset:
    let
      sshAcceptRules = builtins.filter (statements: matchesSshPort statements && hasAccept statements) (
        rulesOfChain chainName ruleset
      );
      isAllowed =
        statements:
        isDynamicSshLimitRule {
          protocol = "ip";
          setName = "ssh_limit_v4";
        } statements
        || isDynamicSshLimitRule {
          protocol = "ip6";
          setName = "ssh_limit_v6";
        } statements;
    in
    builtins.length sshAcceptRules == 2 && builtins.all isAllowed sshAcceptRules;

  # A brute-force set must be checked before the per-source SSH accept rule
  # and populated by a port-22 `ct state new` rule after it.
  hasOrderedBruteforceGuard =
    {
      bruteforceSet,
      chainName,
      limitSet,
      protocol,
      ruleset,
    }:
    let
      saddr = payloadExpr protocol "saddr";
      rules = indexedRules chainName ruleset;
      dropRule = lib.findFirst (
        entry:
        isSshPort entry.statements
        && hasMatch {
          left = saddr;
          right = "@${bruteforceSet}";
        } entry.statements
        && hasDrop entry.statements
      ) null rules;
      acceptRule = lib.findFirst (
        entry:
        isDynamicSshLimitRule {
          inherit protocol;
          setName = limitSet;
        } entry.statements
      ) null rules;
      fillRule = lib.findFirst (
        entry:
        isSshPort entry.statements
        && isNewState entry.statements
        && hasDrop entry.statements
        && builtins.any (
          statement:
          statement ? set
          && (statement.set.op == "add" || statement.set.op == "update")
          && statement.set.set == "@${bruteforceSet}"
          && statement.set.elem == saddr
        ) entry.statements
      ) null rules;
    in
    hasDynamicAddrSet {
      inherit protocol ruleset;
      setName = bruteforceSet;
    }
    && dropRule != null
    && acceptRule != null
    && fillRule != null
    && dropRule.index < acceptRule.index
    && acceptRule.index < fillRule.index;

  blocklistPrecedesEstablished =
    chainName: ruleset:
    let
      rules = indexedRules chainName ruleset;
      blocklistRule = lib.findFirst (
        entry:
        hasMatch {
          left = payloadExpr "ip" "saddr";
          right = "@blocked_v4";
        } entry.statements
        && hasDrop entry.statements
      ) null rules;
      establishedRule = lib.findFirst (
        entry: isEstablishedRelated entry.statements && hasAccept entry.statements
      ) null rules;
    in
    blocklistRule != null && establishedRule != null && blocklistRule.index < establishedRule.index;

  basicExamples = {
    raw = fixtures.examples.basicFirewall;
    dsl = fixtures.examples.basicFirewallDsl;
  };

  homeRouter = fixtures.examples.homeRouterDsl;
in
{
  testBasicFirewallsAreEquivalent = {
    expr = normalizeFirewall basicExamples.raw == normalizeFirewall basicExamples.dsl;
    expected = true;
  };

  testBasicFirewallsHaveDropInputAndFinalReject = {
    expr = lib.mapAttrs (_: hasInputDropPolicyAndFinalReject) basicExamples;
    expected = {
      raw = true;
      dsl = true;
    };
  };

  testBasicFirewallsHaveDropForwardChain = {
    expr = lib.mapAttrs (
      _: ruleset:
      let
        forward = (byName (addObjectsOf "chain" ruleset)).forward or null;
        rules = rulesOfChain "forward" ruleset;
      in
      forward != null
      && forward.type == "filter"
      && forward.hook == "forward"
      && forward.policy == "drop"
      && allForwardAcceptsAreExpected ruleset
      && builtins.any (statements: isEstablishedRelated statements && hasAccept statements) rules
      && builtins.any (statements: isInterface "eth1" statements && hasAccept statements) rules
      && builtins.any (statements: isDnatStatus statements && hasAccept statements) rules
    ) basicExamples;
    expected = {
      raw = true;
      dsl = true;
    };
  };

  testBasicFirewallsAllowLoopbackAndIcmpv6Nd = {
    expr = lib.mapAttrs (
      _: ruleset:
      builtins.any (statements: isInterface "lo" statements && hasAccept statements) (
        rulesOfChain "input" ruleset
      )
      && hasIcmpv6NdAccept {
        routerSolicitChain = "input";
        routerSolicitNeedsEth1 = true;
        inherit ruleset;
      }
    ) basicExamples;
    expected = {
      raw = true;
      dsl = true;
    };
  };

  testBasicFirewallsTieTrustedSubnetsToInternalInterface = {
    expr = lib.mapAttrs (
      _: ruleset:
      let
        trustedRules = builtins.filter (hasMatch {
          left = payloadExpr "ip" "saddr";
          right = "@trusted_v4";
        }) (rulesOfChain "input" ruleset);
      in
      trustedRules != [ ] && builtins.all (isInterface "eth1") trustedRules
    ) basicExamples;
    expected = {
      raw = true;
      dsl = true;
    };
  };

  testBasicFirewallsLimitSshPerSource = {
    expr = lib.mapAttrs (
      _: ruleset:
      hasDynamicSshLimit {
        chainName = "input";
        protocol = "ip";
        inherit ruleset;
        setName = "ssh_limit_v4";
      }
      && hasDynamicSshLimit {
        chainName = "input";
        protocol = "ip6";
        inherit ruleset;
        setName = "ssh_limit_v6";
      }
      && everySshAcceptIsPerSourceLimited "input" ruleset
    ) basicExamples;
    expected = {
      raw = true;
      dsl = true;
    };
  };

  testBasicFirewallsRateLimitLogsApartFromReject = {
    expr = lib.mapAttrs (_: logRulesAreRateLimitedApartFromVerdict) basicExamples;
    expected = {
      raw = true;
      dsl = true;
    };
  };

  testHomeRouterHasDropInputFinalRejectAndZoneMap = {
    expr =
      let
        iifZone = (byName (addObjectsOf "map" homeRouter)).iif_zone or null;
      in
      hasInputDropPolicyAndFinalReject homeRouter
      && iifZone != null
      &&
        iifZone.elem == [
          [
            "eth0"
            {
              jump = {
                target = "zone_wan";
              };
            }
          ]
          [
            "eth1"
            {
              jump = {
                target = "zone_lan";
              };
            }
          ]
        ];
    expected = true;
  };

  testHomeRouterChecksBlocklistBeforeEstablished = {
    expr =
      blocklistPrecedesEstablished "input" homeRouter
      && blocklistPrecedesEstablished "forward" homeRouter;
    expected = true;
  };

  testHomeRouterForwardChainOffloadsSeparatelyAndAllowsDnat = {
    expr =
      let
        forward = (byName (addObjectsOf "chain" homeRouter)).forward or null;
        rules = indexedRules "forward" homeRouter;
        flowRule = lib.findFirst (
          entry:
          isEstablishedRelated entry.statements
          && builtins.any (statement: statement ? flow) entry.statements
          && !hasAccept entry.statements
        ) null rules;
        establishedAccept = lib.findFirst (
          entry:
          isEstablishedRelated entry.statements
          && hasAccept entry.statements
          && !(builtins.any (statement: statement ? flow) entry.statements)
        ) null rules;
      in
      forward != null
      && forward.type == "filter"
      && forward.hook == "forward"
      && forward.policy == "drop"
      && allForwardAcceptsAreExpected homeRouter
      && flowRule != null
      && establishedAccept != null
      && flowRule.index < establishedAccept.index
      && builtins.any (entry: isInterface "eth1" entry.statements && hasAccept entry.statements) rules
      && builtins.any (entry: isDnatStatus entry.statements && hasAccept entry.statements) rules;
    expected = true;
  };

  testHomeRouterAllowsIcmpv6Nd = {
    expr = hasIcmpv6NdAccept {
      routerSolicitChain = "zone_lan";
      routerSolicitNeedsEth1 = false;
      ruleset = homeRouter;
    };
    expected = true;
  };

  testHomeRouterLimitsSshPerSourceApartFromIcmp = {
    expr =
      let
        icmpLimits = lib.concatMap (
          statements:
          if
            hasMatch {
              left = payloadExpr "ip" "protocol";
              op = "==";
              right = "icmp";
            } statements
          then
            builtins.filter (statement: statement ? limit) statements
          else
            [ ]
        ) (rulesOfChain "input" homeRouter);
      in
      icmpLimits != [ ]
      && hasDynamicSshLimit {
        chainName = "zone_wan";
        protocol = "ip";
        ruleset = homeRouter;
        setName = "ssh_limit_v4";
      }
      && hasDynamicSshLimit {
        chainName = "zone_wan";
        protocol = "ip6";
        ruleset = homeRouter;
        setName = "ssh_limit_v6";
      }
      && everySshAcceptIsPerSourceLimited "zone_wan" homeRouter;
    expected = true;
  };

  testHomeRouterPopulatesBruteforceSets = {
    expr =
      hasOrderedBruteforceGuard {
        bruteforceSet = "ssh_bruteforce_v4";
        chainName = "zone_wan";
        limitSet = "ssh_limit_v4";
        protocol = "ip";
        ruleset = homeRouter;
      }
      && hasOrderedBruteforceGuard {
        bruteforceSet = "ssh_bruteforce_v6";
        chainName = "zone_wan";
        limitSet = "ssh_limit_v6";
        protocol = "ip6";
        ruleset = homeRouter;
      };
    expected = true;
  };

  testHomeRouterRateLimitsLogsApartFromVerdict = {
    expr = logRulesAreRateLimitedApartFromVerdict homeRouter;
    expected = true;
  };

  testApiDocsTableExampleIsNotDormant = {
    expr =
      let
        apiDoc = builtins.readFile ../../docs/api.md;
        heading = "### Declarative table tree\n";
        parts = lib.splitString heading apiDoc;
        exampleBlock = builtins.elemAt (lib.splitString "```" (builtins.elemAt parts 1)) 1;
      in
      builtins.length parts == 2 && !(lib.hasInfix "dormant" exampleBlock);
    expected = true;
  };

  testAllExamplesRenderJsonTextAndBlock = {
    expr =
      let
        blocksRender =
          children:
          builtins.all (tree: builtins.isString (nftlib.toTextBlock tree)) (
            builtins.filter isTableTree children
          );
      in
      {
        basicRaw =
          builtins.isString (nftlib.toJson basicExamples.raw)
          && builtins.isString (nftlib.toText basicExamples.raw);
        basicDsl =
          builtins.isString (nftlib.toJson basicExamples.dsl)
          && builtins.isString (nftlib.toText basicExamples.dsl)
          && blocksRender fixtures.exampleChildren.basicFirewallDsl;
        homeRouterDsl =
          builtins.isString (nftlib.toJson homeRouter)
          && builtins.isString (nftlib.toText homeRouter)
          && blocksRender fixtures.exampleChildren.homeRouterDsl;
      };
    expected = {
      basicRaw = true;
      basicDsl = true;
      homeRouterDsl = true;
    };
  };
}
