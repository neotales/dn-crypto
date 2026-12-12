# dn-crypto

This repository contains five .NET libraries. `dev` is the integration branch. Use `crypto.slnx`; preserve public APIs, package project references, public API catalogs, fixtures and notices. Do not imply a release from the local placeholder version.

Build and test with .NET SDK 11.0.100:

```sh
dotnet restore crypto.slnx --locked-mode
dotnet build crypto.slnx -c Release --no-restore
dotnet test --solution crypto.slnx -c Release --no-build
```

Regenerate lockfiles with `dotnet restore crypto.slnx` after changing central versions and verify locked restore. Tests are offline; optional local CLI interoperability tests run only when their tools are available. Do not use real credentials or credential stores in tests. Do not commit credentials, publish packages, tag, or push without authorization.
