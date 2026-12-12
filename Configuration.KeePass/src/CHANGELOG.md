# Neotales.Extensions.Configuration.KeePass changelog

All notable changes to this package are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this package
follows [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## Unreleased

### Added

- The package. `AddKeePass` adds a KeePass database to an
  `IConfigurationBuilder`, and `KeePassConfigurationProvider` reads one into
  configuration.
- The master password from a literal, from a key in the configuration built
  before the source was added, or from an environment variable, and a
  credentials factory for a key file, a hardware token or anything else.
- `EntryPathPrefix` to read one group instead of the whole database,
  `ConfigureEntryValues` to adapt an entry's shape, `IncludeUserName` to leave
  account names out, and a duplicate-key policy that refuses by default.
- Optional reload: a `FileSystemWatcher` for a file, or a caller-supplied change
  token for anything else, debounced, and a failed reload keeps the last data
  that loaded.

### Not included

- Writing to a database. This is a configuration source and nothing else.
