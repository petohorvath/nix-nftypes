# A module property, such as `lib.mkIf` or `lib.mkMerge`, is never data:
# only an option definition resolves one. Passed as a value, the module
# system checked the resolved value while the caller got the property
# back, so it rendered as `{"condition": …}` or `{"contents": …}`. Every
# public entry point throws on one, naming where it sits.
{ lib, nftlib, ... }:
let
  inherit (nftlib)
    dsl
    toJson
    toText
    toTextBlock
    types
    validate
    ;

  table = {
    family = "inet";
    name = "t";
  };

  # A raw base chain command whose body holds a library's marker.
  markedChain = fields: {
    add.chain = {
      _type = "mylib.chain";
      family = "inet";
      table = "t";
      name = "input";
      type = "filter";
      hook = "input";
      prio = 0;
      policy = "drop";
    }
    // fields;
  };

  hint = "which only the module system resolves; build the value with lib\\.optional, lib\\.optionalAttrs, or `//`$";
in
{
  testValidateTopLevelMkIfThrows = {
    expr = validate types.statement (lib.mkIf true { accept = null; });
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: validate: got lib\\.mkIf, ${hint}";
    };
  };

  testValidateNestedMkMergeThrows = {
    expr = validate types.ruleset {
      nftables = [
        {
          add.table = lib.mkMerge [
            { family = "inet"; }
            { name = "t"; }
          ];
        }
      ];
    };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: validate: nftables\\.0\\.add\\.table: got lib\\.mkMerge, ${hint}";
    };
  };

  testValidateMkDefaultThrows = {
    expr = validate types.ruleset {
      nftables = [
        {
          add.table = table // {
            name = lib.mkDefault "u";
          };
        }
      ];
    };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: validate: nftables\\.0\\.add\\.table\\.name: got lib\\.mkOverride, as lib\\.mkDefault and lib\\.mkForce make, ${hint}";
    };
  };

  testValidateMkBeforeThrows = {
    expr = validate types.ruleset { nftables = lib.mkBefore [ ]; };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: validate: nftables: got lib\\.mkOrder, as lib\\.mkBefore and lib\\.mkAfter make, ${hint}";
    };
  };

  # Cleaning strips a library's own `_type` marker and renders the value
  # under it, so a module property there would reach nft, which ignores a
  # `policy` it can't read and loads the chain without one.
  testMarkedValuePasses = {
    expr = toJson {
      nftables = [
        {
          add.table = table // {
            _type = "mylib.table";
          };
        }
      ];
    };
    expected = toJson { nftables = [ { add.table = table; } ]; };
  };

  testToJsonMarkedBodyThrows = {
    expr = toJson { nftables = [ (markedChain { policy = lib.mkForce "drop"; }) ]; };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: toJson: nftables\\.0\\.add\\.chain\\.policy: got lib\\.mkOverride, as lib\\.mkDefault and lib\\.mkForce make, ${hint}";
    };
  };

  testToTextMarkedBodyThrows = {
    expr = toText { nftables = [ (markedChain { prio = lib.mkDefault 0; }) ]; };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: toText: nftables\\.0\\.add\\.chain\\.prio: got lib\\.mkOverride, as lib\\.mkDefault and lib\\.mkForce make, ${hint}";
    };
  };

  testRulesetMarkedBodyThrows = {
    expr = dsl.ruleset [ (markedChain { policy = lib.mkIf true "drop"; }) ];
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.ruleset: 0\\.add\\.chain\\.policy: got lib\\.mkIf, ${hint}";
    };
  };

  testNestedMarkersThrow = {
    expr = toJson {
      _type = "mylib.ruleset";
      nftables = [ (markedChain { policy = lib.mkForce "drop"; } // { _type = "mylib.command"; }) ];
    };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: toJson: nftables\\.0\\.add\\.chain\\.policy: got lib\\.mkOverride, as lib\\.mkDefault and lib\\.mkForce make, ${hint}";
    };
  };

  # These kinds can refer to themselves, so a search that entered one might
  # not end, or might force an option without a value. `dsl.ruleset` passes
  # a raw command's values through.
  testSelfReferentialKindsPass = {
    expr =
      let
        passes =
          value:
          builtins.length
            (dsl.ruleset [
              {
                add.table = table // {
                  comment = value;
                };
              }
            ]).nftables == 1;
        configuration = lib.evalModules {
          modules = [ { options.unset = lib.mkOption { type = lib.types.str; }; } ];
        };
        cyclic = marker: lib.fix (self: marker // { inherit self; });
      in
      {
        configuration = passes configuration;
        derivation = passes (cyclic {
          type = "derivation";
        });
        flake = passes (cyclic {
          _type = "flake";
        });
        option = passes configuration.options.unset;
        optionType = passes lib.types.str;
        pkgs = passes (cyclic {
          _type = "pkgs";
        });
      };
    expected = {
      configuration = true;
      derivation = true;
      flake = true;
      option = true;
      optionType = true;
      pkgs = true;
    };
  };

  testStatementBuilderBodyThrows = {
    expr = dsl.log (lib.mkIf true { prefix = "x "; });
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.log: got lib\\.mkIf, ${hint}";
    };
  };

  testStatementBuilderFieldThrows = {
    expr = dsl.log { prefix = lib.mkIf true "x "; };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.log: prefix: got lib\\.mkIf, ${hint}";
    };
  };

  testCommandBuilderBodyThrows = {
    expr = dsl.add.set (
      lib.mkMerge [
        (table // { name = "s"; })
        { type = "ipv4_addr"; }
      ]
    );
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.add\\.set: got lib\\.mkMerge, ${hint}";
    };
  };

  testTableTreeThrows = {
    expr = toJson (
      dsl.ruleset [
        (dsl.table "inet" "t" {
          sets.s = lib.mkMerge [ { type = "ipv4_addr"; } ];
        })
      ]
    );
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.table inet\\.t: sets\\.s: got lib\\.mkMerge, ${hint}";
    };
  };

  testTableTreeRuleThrows = {
    expr = toTextBlock (
      dsl.table "inet" "t" {
        chains.c.rules = [ [ (lib.mkIf false dsl.accept) ] ];
      }
    );
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.table inet\\.t: chains\\.c\\.rules\\.0\\.expr\\.0: got lib\\.mkIf, ${hint}";
    };
  };

  testRulesetChildThrows = {
    expr = dsl.ruleset [ (lib.mkIf false { add.table = table; }) ];
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.ruleset: 0: got lib\\.mkIf, ${hint}";
    };
  };

  testRulesetRawCommandFieldThrows = {
    expr = dsl.ruleset [
      {
        add.table = table // {
          name = lib.mkForce "u";
        };
      }
    ];
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: dsl\\.ruleset: 0\\.add\\.table\\.name: got lib\\.mkOverride, as lib\\.mkDefault and lib\\.mkForce make, ${hint}";
    };
  };

  testToJsonThrows = {
    expr = toJson { nftables = [ (lib.mkIf true { add.table = table; }) ]; };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: toJson: nftables\\.0: got lib\\.mkIf, ${hint}";
    };
  };

  testToTextThrows = {
    expr = toText { nftables = [ { add.table = lib.mkMerge [ table ]; } ]; };
    expectedError = {
      type = "ThrownError";
      msg = "^nix-nftypes: toText: nftables\\.0\\.add\\.table: got lib\\.mkMerge, ${hint}";
    };
  };
}
