# dn-crypto

Five .NET libraries: `Neotales.Crypto`, `Neotales.Crypto.X509`, `Neotales.Age`, `Neotales.KeePass`, and `Neotales.Extensions.Configuration.KeePass`. Each directory contains its source and tests. OTP libraries are not part of this repository.

Extracted from dn-lib commit `2bd3108166c8725275011b49ffeb10cb6aac1d3f` (GitOrigin-RevId `79faf48ab85d23fcdbf64e29924ac0338841cb58`). The package version is a local placeholder, not a release claim. See individual package READMEs and third-party notices.

With .NET SDK 11.0.100:

```sh
dotnet restore crypto.slnx --locked-mode
dotnet build crypto.slnx -c Release --no-restore
dotnet test --solution crypto.slnx -c Release --no-build
```
