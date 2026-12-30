## Required checks

The development shell, loaded by `nix develop` or by direnv through `.envrc`, supplies Nix, nix-unit, treefmt with the formatters and linters of `dev/treefmt.nix`, statix, and the parser tools.

```sh
nix fmt                     # format and fix the tree, for a failing `treefmt` check; review the diff
nix build -L .#checks.x86_64-linux.lint  # statix and the nixpkgs-source policy
nix-unit --flake .#tests.systems.x86_64-linux.unit  # the unit suites, for a fast loop; append .<suite> for one
nix-unit --flake .#tests.systems.x86_64-linux.unit.<suite> --attr <test>  # one test
nix build -L .#checks.x86_64-linux.integration-<suite>  # one integration suite with its probes; the nft probes need KVM
nix flake check --no-build  # evaluates every check without KVM; run after moving or renaming a file
nix flake check -L          # every check, VM tests included, with the locked nixpkgs; needs KVM
nix build -L .#checks.x86_64-linux.<name>  # one check; a live test runs in a NixOS VM and needs KVM
```

Run each system on a native builder: the tests run that system's `nft`, so `nix flake check --all-systems` from one architecture does not verify the other.

CI calls the shared [project policy](https://github.com/petohorvath/nixos-project-policy/blob/v0.6/POLICY.md) from [`.github/workflows/check.yml`](.github/workflows/check.yml). It builds the checks on `x86_64-linux` and `aarch64-linux` with the locked nixpkgs and with the policy's stable and unstable pins: the VM tests in its `VM tests` jobs and the other checks in its `Tests` jobs. A pull request merges only after the policy statuses pass. To run the same checks locally:

```sh
nix run github:petohorvath/nixos-project-policy/v0.6 -- check .
nix run github:petohorvath/nixos-project-policy/v0.6 -- test . --nixpkgs locked
nix run github:petohorvath/nixos-project-policy/v0.6 -- test . --nixpkgs locked --vm
```

`test` also accepts `--nixpkgs stable` and `--nixpkgs unstable`; with `--vm` it builds only the VM tests, and skips them on a host without KVM. `docs/upstream-sync.md` describes the test matrix and the daily policy-pin source watch. For ad-hoc parser checks, `nix develop .#review` supplies just nftables and util-linux; review sandboxes run commands through `tooling/review-env.sh`, described in `.greptile/rules.md`.

## Agent skills

Shared agent workflow conventions live in [petohorvath/meta](https://github.com/petohorvath/meta/tree/main/docs/agents) (`meta/docs/agents/` at the devnix-labs workspace root): [issue-tracker.md](https://github.com/petohorvath/meta/blob/main/docs/agents/issue-tracker.md), [triage-labels.md](https://github.com/petohorvath/meta/blob/main/docs/agents/triage-labels.md), and [domain.md](https://github.com/petohorvath/meta/blob/main/docs/agents/domain.md). Repository-specific settings:

- **Issue tracker**: GitHub Issues for `petohorvath/nix-nftypes`; PRs as a request surface: no.
- **Triage labels**: the five default triage roles (`needs-triage`, `needs-info`, `ready-for-agent`, `ready-for-human`, `wontfix`).
- **Domain docs**: single-context layout with root `GLOSSARY.md` and `docs/adr/`.
