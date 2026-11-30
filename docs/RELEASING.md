# Releasing

0. If dependencies changed since the last release, regenerate the credits: `cargo about generate about.hbs -o THIRD_PARTY.md` (needs `cargo install --locked cargo-about --features cli`). It fails on a license not listed in `about.toml`; review it for AGPL compatibility before adding it. Commit the result.
1. Run `scripts/release.sh X.Y.Z`. It sets `version` in `Cargo.toml`, runs `cargo fmt --check` and `cargo test`, commits `Release vX.Y.Z` and tags `vX.Y.Z`.
2. Push: `git push origin main vX.Y.Z`.
3. The tag starts `.github/workflows/release.yml`:
   - `test`: the tag must equal the `Cargo.toml` version; `cargo fmt --check`; `cargo test --locked`.
   - `build`: native runners (`ubuntu-24.04`, `ubuntu-24.04-arm`) build `x86_64` and `aarch64` musl binaries with `--release --locked`. Each is checked to be static and is run once (`install --dry-run --root <tmp>`).
   - `release`: `SHA256SUMS` is made and a GitHub Release is created with both binaries, `SHA256SUMS` and `install.sh`.
4. On a host: `curl -fsSL https://raw.githubusercontent.com/btafoya/postmarkapp2jmapserver/main/install.sh | bash` installs or upgrades (`upgrade --yes`, then `doctor`; 0 problems is the pass mark).

## When it fails

- A failed run leaves no release. Fix, delete the tag (`git tag -d vX.Y.Z; git push origin :refs/tags/vX.Y.Z`), and run `scripts/release.sh` again, or re-tag the new commit.
- `install.sh` fetches the binary for its version from the release, so a release without both binaries and `SHA256SUMS` cannot be installed (it stops at the checksum).
- The `upgrade` rollback path is covered by tests only; the first live upgrade through `install.sh` is its first real run.
- `install.sh` on `main` is what the one-liner serves, whatever the release; keep it compatible with the previous release's `install`/`upgrade` flags.
