# Third party notices

`Neotales.KeePass` is MIT licensed. It carries one piece of third party material,
and it is listed here because attribution travels with the code.

## The vendored KDBX test databases

| File | Origin | Licence |
| --- | --- | --- |
| `test/Fixtures/kdbx/keepass-rs-*.kdbx` | [keepass-rs](https://github.com/sseemayer/keepass-rs), commit `5fb4f30`, `tests/resources` | MIT |

Four databases, written by a Rust implementation of the format rather than by
this one. They are the evidence behind the KDBX 4 rows of the compatibility
table, and they are the only way this package's KDBX 4 reader is tested against
something it did not write. `keepass-rs-LICENSE` sits beside them in the same
folder.

The KeePassXC fixture, `keepassxc-minimal.kdbx.base64`, is a database this
repository generated with the reference tool rather than a third party file, and
`manifest.json` records the tool version it was made with.

## Nothing else

There is no other third party code in this package, and it takes no third party
package reference beyond `Neotales.Crypto`, which is this repository's own
primitives package. The test project is never packed, so its dependencies never
reach a consumer.
