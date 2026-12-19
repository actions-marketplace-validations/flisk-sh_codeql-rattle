# codeql-rattle

> **Community project.** Not made, endorsed or supported by GitHub, the CodeQL team or the authors of Rattle. It does not use CodeQL: it reads Rattle source and Bazel files with a small lexer and reports through SARIF.

**Published on the GitHub Marketplace:** [Rattle Analyzer for Code Scanning](https://github.com/marketplace/actions/rattle-analyzer-for-code-scanning).

Rattle here is the dependently typed, Rust-like language at [anthropics/rattle](https://github.com/anthropics/rattle), whose contracts and proofs are written in AnTT.

Static checks for `*.rt`, `BUILD.bazel` and `BUILD` files that write [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html), so results appear under Code scanning next to CodeQL.

CodeQL does not analyze Rattle. A verified build proves a lot, but Rattle's [threat model](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md) lists what a reader still has to check by hand: contracts that say less than they read, foreign functions whose contracts become axioms, and builds that skip proofs. These rules point a reviewer at those places in a pull request.

## Rules

| Rule | Level | What it flags |
| --- | --- | --- |
| `pattern-binds-name` | warning | In a `requires`, `ensures`, `panics_only_if`, `total_if` or `limited_to` clause, `Some LIMIT ↦`, `Some 1u8 ↦`, `Some -1 ↦` or `Some 'a' ↦`. Each binds a new variable and matches any `Some`. Write `Some k ↦ k ≡ types.LIMIT` |
| `safe-pointer-import` | warning | A `safe fn` in an `extern` block that takes a raw pointer and has no starred clause (`requires*`, `ensures*`), so its axiom says it touches nothing behind the pointer |
| `unproved-build` | warning | A `rattle_*` Bazel rule with `proved = False`, or a non-empty `unproved` or `unproved_tests` list |
| `literal-secret` | error | A `let`, `const` or `static` whose name looks like `password`, `secret`, `token` or `api_key`, assigned a non-empty string literal |
| `foreign-axiom` | note | Each function declared in an `extern "C"` or `extern "Rust"` block. Its contract is an axiom, and one false axiom voids every guarantee |
| `crate-axiom` | note | A `rattle_*` Bazel rule with a non-empty `axioms` list, such as `Prim.Axiom.lem` |

There is no Rattle parser. A lexer skips `//` and nested `/* */` comments, reads strings, raw strings, chars and lifetimes, and inside a contract clause treats `--` as an AnTT comment, so text in any of those is never reported. `extern "Rattle"` blocks and `extern "C" fn` definitions are not imports and are not reported. Rules look at token shapes only, so expect misses (a constant renamed by `use`, a hyphenated AnTT name, the other cases in the threat model) and some false positives. Text the lexer cannot read becomes a SARIF notification.

On Rattle's own repository (3,676 files), the analyzer reads every file without a lexer problem and reports no `pattern-binds-name`, `safe-pointer-import` or `literal-secret` result.

## Use it in a repository

Add a job that checks out your repository and runs the action, pinned to a full commit SHA. A tag such as `@v1.0.2` can be moved to other code later, so use the SHA even though the Marketplace's "Use latest version" button offers the tag. Get the SHA of a release with:

```bash
gh api repos/flisk-sh/codeql-rattle/commits/v1.0.2 --jq .sha
```

Then pin it, with the version as a comment:

```yaml
name: 🐍 Rattle

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

jobs:
  rattle:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v7
        with:
          persist-credentials: false
      - uses: flisk-sh/codeql-rattle@<full commit SHA> # v1.0.2
```

Inputs:

- `patterns`: space-separated globs. Default `**/*.rt **/BUILD.bazel **/BUILD`.
- `category`: SARIF category in Code scanning. Default `/language:rattle`.
- `fail-on-findings`: set to `"true"` to fail the step on any result, notes included. Default `"false"`, report only.

If no files match `patterns`, the analyzer logs a warning and writes an empty SARIF report. The scan still succeeds.

## Run it locally

```bash
python3 rattle_analyze.py --root path/to/project --output codeql-rattle.sarif
python3 -m unittest discover -s tests -t . -v
```

Python 3.9 or newer is enough. There are no dependencies.

`--root` must point to an existing directory. If it names a missing path or a file, the CLI exits with status 2 before writing a report.

## Status

Early. The rule set is small, each rule has tests, and each rule comes from Rattle's own docs: the [threat model](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL.md) and its [details](https://github.com/anthropics/rattle/blob/main/rattle/docs/THREAT_MODEL_DETAILS.md), the [guide](https://github.com/anthropics/rattle/blob/main/rattle/docs/GUIDE.md) and the [FFI notes](https://github.com/anthropics/rattle/blob/main/rattle/compiler/backend/abi/ffi/README.md). Rattle is a research preview, so its syntax may change under these rules. The action runs on GitHub in this repository's self test, on the fixtures, but not yet from another repository.

## Releasing

1. Bump `TOOL_VERSION` in `rattle_analyze.py`, and the version in the "Use it in a repository" example, and merge it to `main`.
2. Tag the merge commit `vX.Y.Z` (the same version, with the `v`) and push the tag. The release workflow checks that the tag matches `TOOL_VERSION`, runs the tests and creates the GitHub release, titled with the tag and with generated notes. Do not create the release on the release page with a new tag: a tag without the `v` fails that check.
3. 🏪 Marketplace then publishes the release to the GitHub Marketplace. GitHub has no API for that, only a checkbox on the release page, so the workflow signs in to github.com in Google Chrome and ticks it. It reads `MARKETPLACE_LOGIN`, `MARKETPLACE_PASSWORD` and `MARKETPLACE_TOTP_SECRET` (the authenticator-app setup key of an account with two-factor authentication) from the `marketplace` environment, which only `main` can use. To publish an older release, run 🏪 Marketplace by hand with its tag.

## License

MIT. See [LICENSE](LICENSE).
