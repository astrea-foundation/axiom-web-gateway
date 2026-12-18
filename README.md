# Astrea AI Web Gateway (internal codename: Axiom)

A Rust gateway for **Tinfoil Containers on AMD SEV-SNP or Intel TDX**. Browsers verify the
measured gateway and its keys, encrypt to it, and receive authenticated streams.
The gateway reuses Astrea AI's attested provider-E2EE client for upstream inference.
The ordinary platform backend handles ciphertext, admission and account billing.

Internal Rust crate names, the Go verifier module, npm package `@axiom/web-gateway`,
OCI image repositories, environment variables, wire protocols/headers, and attested
key IDs retain the frozen `axiom`/`Axiom` codename for protocol and release compatibility.

Includes the Rust service, the pinned native Go Tinfoil verifier executable,
a TypeScript SDK with an offline WebCrypto browser verifier worker (`@tinfoilsh/verifier`),
Docker images and a measured deployment config generator.
Azure dependencies and appliance tooling have been removed. Local checks and
container builds pass; hosted Tinfoil qualification is still required. No
production gateway has been deployed.

```sh
pnpm install --frozen-lockfile
cargo test --workspace --locked
pnpm build && pnpm test
sh scripts/build-container.sh
```

See [deployment](docs/tinfoil.md), [development](docs/development.md) and the
[documentation index](docs/README.md). Provider crates are pinned Cargo Git
dependencies; no Desktop submodule or neighboring checkout is required.
Development targets `dev`. Source, measured Tinfoil config and release workflows
live in this public repository. Production promotion requires explicit authorization.

Licensed under [Apache-2.0](LICENSE).
