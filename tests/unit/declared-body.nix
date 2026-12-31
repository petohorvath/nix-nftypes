{
  helpers,
  internal,
  lib,
  nftlib,
  ...
}:

/*
  A declared body (lib/dsl/structure/declared-body.nix): the rules of
  ADR 0009 that every `add` and `create` builder and every Table tree
  applies to the body of an object it declares. `ruleTests` and `orderTests`
  hold the rules, against the module itself. `wiringTests` hold each caller
  to the module, for every kind, so a kind added later cannot bypass it.
*/

let
  inherit (helpers) capitalise commandJson;
  inherit (nftlib) dsl toJson;
  inherit (internal) dslDeclaredBody dslLocation dslObjectKinds;

  scope = {
    family = "ip";
    table = "t";
  };
  named = scope // {
    name = "o";
  };
  # A valid body of each kind.
  bodies = {
    table = {
      family = "ip";
      name = "t";
    };
    chain = named;
    rule = scope // {
      chain = "c";
      statements = [ dsl.accept ];
    };
    set = named // {
      type = "ipv4_addr";
    };
    map = named // {
      type = "ipv4_addr";
      dataType = "verdict";
    };
    element = named // {
      elements = [ "10.0.0.1" ];
    };
    flowtable = named // {
      hook = "ingress";
      prio = 0;
    };
    counter = named;
    quota = named;
    ctHelper = named;
    limit = named // {
      rate = 1;
      per = "second";
    };
    ctTimeout = named;
    ctExpectation = named;
    ctCount = named // {
      val = 1;
    };
    secmark = named;
    synproxy = named // {
      mss = 1460;
      wscale = 7;
    };
  };
  baseChain = named // {
    type = "filter";
    hook = "input";
    prio = "filter";
  };

  # The module at a builder's location named for the kind, so that a test
  # pins the path the module adds to its caller's.
  prepare = kind: body: dslDeclaredBody.${kind} (dslLocation.builder [ kind ]) body;
  rejects = kind: body: message: {
    expr = prepare kind body;
    expectedError.msg = "^nix-nftypes: dsl\\.${kind}: ${message}";
  };

  bareName = "name: a declared object takes its bare name; drop the leading `@`, which only a Reference adds$";
  noHandle = "handle: nft ignores a handle on add, create, and rename, and a Table tree adds its objects; a handle appears in Read-back";
  needsHook = "prio: a Symbolic priority resolves for the chain's family and hook; give both, or an int priority$";

  forEachKind =
    prefix: suffix: test: kinds:
    lib.mapAttrs' (
      kind: body: lib.nameValuePair "${prefix}${capitalise kind}${suffix}" (test kind body)
    ) kinds;

  ruleTests =
    forEachKind "test" "HandleRejected" (
      kind: body: rejects kind (body // { handle = 3; }) noHandle
    ) bodies
    # Every kind a Reference can name.
    // forEachKind "test" "NameWithAtRejected" (
      kind: _: rejects kind (bodies.${kind} // { name = "@o"; }) bareName
    ) dslObjectKinds
    // {
      testEveryKindHasABody = {
        expr = builtins.attrNames dslDeclaredBody;
        expected = builtins.attrNames bodies;
      };

      # No Reference names a table or a chain, so ADR 0009 leaves their
      # names as written, and an element's `name` selects a set.
      testNamesOutsideTheAtRule = {
        expr = lib.mapAttrs (kind: _: (prepare kind (bodies.${kind} // { name = "@o"; })).name) {
          table = null;
          chain = null;
          element = null;
        };
        expected = {
          table = "@o";
          chain = "@o";
          element = "o";
        };
      };

      # A body leaves in its JSON spelling, without its null fields.
      testBodyTakesJsonSpelling = {
        expr = prepare "map" (
          bodies.map
          // {
            elements = [ ];
            comment = null;
          }
        );
        expected = named // {
          type = "ipv4_addr";
          map = "verdict";
          elem = [ ];
        };
      };

      testSymbolicPriorityResolves = {
        expr = {
          ip = (prepare "chain" baseChain).prio;
          bridge = (prepare "chain" (baseChain // { family = "bridge"; })).prio;
        };
        expected = {
          ip = 0;
          bridge = -200;
        };
      };
      testSymbolicPriorityRejectedAtHook =
        rejects "chain" (baseChain // { prio = "dstnat"; })
          "prio: family 'ip' has no priority 'dstnat' at hook 'input'\\. Valid priorities: any int, filter, mangle, raw, security, srcnat\\.$";
      testSymbolicPriorityNeedsHook = rejects "chain" (removeAttrs baseChain [ "hook" ]) needsHook;
      testSymbolicPriorityNeedsFamily = rejects "chain" (removeAttrs baseChain [ "family" ]) needsHook;
      # nft resolves a flowtable's symbol as netdev's, so it keeps an int.
      testFlowtableSymbolicPriorityRejected = {
        expr = prepare "flowtable" (bodies.flowtable // { prio = "filter"; });
        expectedError.msg = "dsl\\.flowtable\\.prio' is not of type `signed integer'";
      };
    };

  # A body that breaks several rules reports them in one order, whoever
  # declares it: the name, the handle, the spelling or a rule's statements,
  # the priority, then the schema.
  orderTests = {
    testNameBeforeHandle = rejects "set" (
      bodies.set
      // {
        name = "@o";
        handle = 3;
      }
    ) bareName;
    testHandleBeforeSpelling = rejects "set" (
      bodies.set
      // {
        handle = 3;
        elem = [ ];
      }
    ) noHandle;
    testHandleBeforeStatements = rejects "rule" (
      removeAttrs bodies.rule [ "statements" ] // { handle = 3; }
    ) noHandle;
    testHandleBeforePriority = rejects "chain" (
      baseChain
      // {
        prio = "dstnat";
        handle = 3;
      }
    ) noHandle;
    testSpellingBeforeSchema = rejects "set" (
      bodies.set
      // {
        type = 5;
        elem = [ ];
      }
    ) "elem: is the JSON spelling; write `elements`$";
    testPriorityBeforeSchema = rejects "chain" (
      baseChain
      // {
        prio = "dstnat";
        policy = 5;
      }
    ) "prio: family 'ip' has no priority 'dstnat'";
  };
  # Each caller hands every kind to the module: a handle throws at the
  # caller's own location. The parity suites compare what callers emit.
  wiringTests =
    let
      builderRejectsHandle = verb: kind: body: {
        expr = commandJson (dsl.${verb}.${kind} (body // { handle = 3; }));
        expectedError.msg = "^nix-nftypes: dsl\\.${verb}\\.${kind}: ${noHandle}";
      };
      createBodies = removeAttrs bodies [ "rule" ];
      treeRejects = at: message: body: {
        expr = toJson (dsl.ruleset [ (dsl.table "ip" "t" body) ]);
        expectedError.msg = "^nix-nftypes: dsl\\.table ip\\.t: ${at}${message}";
      };
      # The tree gives a body its Scope, and its position says where it is.
      treeObject = kind: body: {
        ${dslObjectKinds.${kind}.plural}.o = removeAttrs body (builtins.attrNames named);
      };
    in
    forEachKind "testAdd" "RejectsHandle" (builderRejectsHandle "add") bodies
    // forEachKind "testCreate" "RejectsHandle" (builderRejectsHandle "create") createBodies
    // forEachKind "testTree" "RejectsHandle" (
      kind: cfg:
      treeRejects "${cfg.plural}\\.o\\." noHandle (treeObject kind (bodies.${kind} // { handle = 3; }))
    ) dslObjectKinds
    // {
      testTreeTableRejectsHandle = treeRejects "" noHandle { handle = 3; };
      testTreeChainRejectsHandle = treeRejects "chains\\.c\\." noHandle { chains.c.handle = 3; };
      testTreeRuleRejectsHandle = treeRejects "chains\\.c\\.rules\\.0\\." noHandle {
        chains.c.rules = [
          {
            inherit (bodies.rule) statements;
            handle = 3;
          }
        ];
      };
      # The tree checks a rule entry's statements itself, but no earlier than
      # the module checks a rule's.
      testTreeRuleHandleBeforeStatements = treeRejects "chains\\.c\\.rules\\.0\\." noHandle {
        chains.c.rules = [ { handle = 3; } ];
      };
      testTreeRuleHandleBeforeSpelling = treeRejects "chains\\.c\\.rules\\.0\\." noHandle {
        chains.c.rules = [
          {
            handle = 3;
            expr = [ dsl.accept ];
          }
        ];
      };
      # The key is the name, which the tree adds to the body.
      testTreeKeyIsTheDeclaredName = treeRejects "sets\\.@o\\." bareName {
        sets."@o".type = "ipv4_addr";
      };
      # A chain's priority resolves for the family the tree gives it.
      testTreeChainPriorityTakesTheTreesFamily =
        treeRejects "chains\\.c\\." "prio: family 'ip' has no priority 'dstnat' at hook 'input'"
          {
            chains.c = {
              type = "filter";
              hook = "input";
              prio = "dstnat";
            };
          };

      testBuildersCoverEveryKind = {
        expr = {
          add = builtins.attrNames dsl.add;
          create = builtins.attrNames dsl.create;
        };
        expected = {
          add = builtins.attrNames bodies;
          create = builtins.attrNames createBodies;
        };
      };
    };
in
ruleTests // orderTests // wiringTests
