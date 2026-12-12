# Third party notices

`Neotales.Crypto.X509` is MIT licensed. It carries one piece of third party
material, and it is listed here because attribution travels with the code.

## The object identifier table

| File | Origin | Licence |
| --- | --- | --- |
| `src/Oids.cs` | [AspNetCoreCertificates](https://github.com/damienbod/AspNetCoreCertificates), `src/CertificateManager/OidLookup.cs` | MIT |

The file is a table of published object identifier constants. The values are
from the IETF arcs and Microsoft's own published arc; the table's shape and
selection are the upstream author's, and the file carries a comment naming it.
The MIT licence text is the same text this repository ships as its own
licence, in [LICENSE.md](../../LICENSE.md).

## Nothing else

There is no other third party code in this package, and it takes no third party
package reference: the build refuses one, and `DependencyPolicyTests` asserts
that the refusal is still declared. The test project is never packed, so its
dependencies never reach a consumer.

`Neotales.Crypto` is MIT licensed and carries no third party material. The
external test vectors include published vectors and documented test keys. The
original notice referred to a test-vector catalog not present in this snapshot.
