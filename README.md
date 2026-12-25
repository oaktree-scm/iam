<img src="https://raw.githubusercontent.com/oaktree-scm/.github/main/headers/iam.svg">

# iam

Knows who someone is and what they may do. [Oak](https://github.com/oaktree-scm) is a source control server: source code, reviews, issues, pipelines and releases in one program.

| Crate | What is in it |
|---|---|
| `oaktree-auth` | Tokens, proofs that a caller holds their key, permissions, permits, rate limits, the audit log |
| `oaktree-iam` | Accounts, organizations, teams, apps, single sign-on, sign-in for workloads, and the gate |

Every operation passes one gate. In a single transaction it checks the caller, asks for a second person where one is needed, runs the operation and writes the audit entry. If a permission changes meanwhile, the transaction starts again with the new facts. So someone who lost access is refused in the same step that would have saved their change.

That is why this is a library inside the server and not a service beside it: a service could only say what was true a moment ago.

A program that uses it implements `Host`, says what it knows about its own resources through `Resources`, and gets everything else. [`another_host.rs`](crates/oaktree-iam/tests/another_host.rs) is a small library of books that does this.

## Work on it

```sh
cargo clippy --workspace --all-targets -- -D warnings
cargo nextest run --workspace
```

The tests use [cargo-nextest](https://nexte.st). The source has no `unsafe` code and no comments; [guard](https://github.com/oaktree-scm/guard) makes the build refuse both.

Oak is version 0.1 and has not been used in production. No license has been chosen yet, so the usual copyright rules apply. Found a security problem? [Report it privately](https://github.com/oaktree-scm/.github/blob/main/SECURITY.md).
