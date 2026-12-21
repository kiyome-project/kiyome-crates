# Contributing to kiyome-crates

kiyome-crates holds the code shared by ronin and unsu: the `kiyome-*` crates, the `kiyome-xtask` gates, `./dev` and the dev image. Both products reimplement software whose current source is under the Business Source License, so the clean-room rules apply here too.

## Clean-room rules (CR-7)

- **A change to a shared crate follows the clean-room rules of every product that uses it.** Today that is ronin (reimplementing Nomad) and unsu (reimplementing Consul); read each product's `docs/spec/02-clean-room.md`. When the rules differ, the stricter one wins.
- **Implementation contributors must not read BUSL source code** (Nomad >= 1.7, current Consul), including the Go `api` packages. Work only from the products' `docs/`, public documentation and recorded fixtures.
- **Protocol facts cite the product's protocol doc.** A wire format, constant or behaviour in a shared crate carries a reference to the `docs/protocol/` page of the product that documents it (in the code comment or the commit message). A fact with no protocol doc behind it does not go in.
- Protocol contributors document behaviour and record fixtures; they do not write the shared code for the same area.
- Declare your team in the PR description (`Clean-room team: protocol | implementation`).
- Do not prompt AI assistants with BUSL source code. CI runs a similarity scanner (CR-4) against the Nomad and Consul trees in an isolated job.
- No BUSL code and no HashiCorp branding (CR-6). Everything here is Apache-2.0.

## Developer Certificate of Origin

Every commit must carry a `Signed-off-by:` trailer (`git commit -s`), certifying the [DCO](https://developercertificate.org/).

## Development environment

Everything runs in the pinned Podman image (`devenv/image.lock`). The host needs only Podman.

```sh
./dev image pull                   # fetch the pinned image; ./dev image verify checks its signature
./dev test                         # cargo nextest run --workspace
./dev cov                          # coverage + gates
./dev cargo clippy --workspace --all-targets -- -D warnings
./dev cargo fmt --all
./dev cargo xtask layers           # crate layering
./dev cargo xtask trace            # requirement traceability report
./dev cargo xtask wire-capture LISTEN UPSTREAM OUTDIR  # recording TCP proxy
./dev bats devenv/tests            # tests for ./dev
```

To try a change in a product, add a `[patch."https://github.com/kiyome-project/kiyome-crates"]` section pointing at your checkout to the product's `.cargo/config.toml`. Never commit it. The `downstream` workflow does the same for ronin and unsu `main` on every PR.

## Gates

A PR passes all of these (the `ci` workflow runs them in the pinned image):

1. `cargo fmt --all --check`, `cargo clippy --workspace --all-targets -- -D warnings`
2. `cargo nextest run --workspace`
3. `cargo xtask layers`, `cargo xtask exemptions --check`
4. `cargo deny check` (advisories, bans, licenses, sources), `cargo audit`, `cargo machete`, `typos`
5. `shellcheck`, `hadolint`, `bats devenv/tests`
6. Coverage (`./dev cov`): `kiyome-codec` and `kiyome-state` >= 95 % line / 90 % branch, every other crate >= 90 % / 80 %, no drop against `coverage-baseline.json`, patch coverage >= 90 %
7. `cargo xtask trace`: every touched requirement is referenced by a test (`// req: XXX-nnn`)
8. `cargo xtask similarity` against the Nomad and Consul corpora
9. `downstream`: ronin and unsu `main` still build and pass their tests against the change
10. Nightly: `cargo-mutants` on `kiyome-codec` and `kiyome-state`, score >= 85 %

Coverage exemptions need `#[cfg_attr(coverage_nightly, coverage(off))]` plus a comment with the exemption marker and a reason. Regenerate the register with `./dev cargo xtask exemptions`. When coverage improves, record the new baseline: `UPDATE_BASELINE=1 ./dev cov`.

## Releases

Products depend on a tag: `kiyome-<name> = { git = "https://github.com/kiyome-project/kiyome-crates", tag = "vX.Y.Z" }`.

- A tag is cut only from a commit whose `ci` and `downstream` runs are green.
- The workspace `version` in `Cargo.toml` is bumped with each tag (it names the next tag).

### Files products copy verbatim

Each product's `dev-sync` job checks that these files equal the copies at the pinned tag. Change them here, tag, and copy; never edit them in a product.

- `dev`
- `devenv/tools.toml`
- `devenv/image.lock`
- `devenv/scripts/coverage.sh`
- `devenv/scripts/mutants.sh`

## Commits

Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat(scope): ...`, `fix: ...`, `build: ...`, `docs: ...`), one logical change per commit.
