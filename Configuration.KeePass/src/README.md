# Neotales.Extensions.Configuration.KeePass

A `Microsoft.Extensions.Configuration` source that binds a configuration section
to entries in a KeePass KDBX database. Use it to read the secrets a deployment
needs at start-up out of the same vault everything else uses, instead of
environment variables and secret files that drift from it.

## Install

```sh
dotnet add package Neotales.Extensions.Configuration.KeePass
```

## Adding it

```csharp
using Neotales.Extensions.Configuration.KeePass;
using Microsoft.Extensions.Configuration;

var configuration = new ConfigurationBuilder()
    .AddEnvironmentVariables()
    .AddKeePass(options =>
    {
        options.FilePath = "/etc/secrets/team.kdbx";
        options.PasswordEnvironmentVariable = "KEEPASS_PASSWORD";
        options.EntryPathPrefix = "app/production";
    })
    .Build();
```

There is also `AddKeePassConfiguration` on an `IHostApplicationBuilder` and on an
`IServiceCollection` with an `IConfigurationManager`, so a host's registrations
read the same way as its other ones.

## What it binds

The fields of every entry in the selected group, keyed by the group path, the
entry title and the field name:

```
app/production
└── database
    └── primary          →  app/production/database:primary:Password
                            app/production/database:primary:URL
```

The keys are relative to the selected group, so `EntryPathPrefix` does not appear
in them. Comparison is case-insensitive, and a group or entry name that is empty
or contains the delimiter is refused rather than folded into a key that means
something else.

Two fields are treated specially. `Title` is the entry's own title and is not
emitted as a value. `UserName` is only emitted when `IncludeUserName` says so,
because an account name is an identifier rather than a secret and a
configuration surface that carries account names is a wider one than most
deployments need.

`ConfigureEntryValues` is where an entry's shape is adapted — a field called
`password` promoted to `Password`, a custom field used, a value left out:

```csharp
options.ConfigureEntryValues = (entry, values) =>
{
    values.Remove("Notes");
    if (entry.Get("Environment") is { Length: > 0 } environment)
    {
        values["Environment"] = environment;
    }
};
```

## What it does not bind

- **A group's or entry's settings.** A group is a container of entries; its name
  is a key segment and nothing else. Auto-type, icons, colours, tags, expiry and
  the history limits are not configuration.
- **A database's own metadata.** The generator, the database name and
  description, the recycle bin, the custom icons and the custom data are not
  configuration.
- **Attachments.** A protected binary is not a string, and a configuration
  surface is strings.
- **An OTP enrolment as a code.** The `otp` field is bound as the
  `otpauth://` text it is, not as a generated code: a configuration value is
  read once, and a code read once is already stale. Use
  [`Neotales.KeePass.Otp.KeePass`](https://www.nuget.org/packages/Neotales.KeePass.Otp.KeePass)
  for that.
- **Changes while the process runs**, unless reload is turned on. See below.
- **A write.** This is a configuration source. Nothing here writes to a
  database.

Binding behavior is covered in the
[provider tests](../test/KeePassConfigurationProviderTests.cs).

## Where the password comes from

Tried in this order, and the first one set wins:

1. `options.Password` — a literal. The least good of the three, because a
   literal in a source file is a secret in a source file.
2. `options.PasswordConfigurationKey` — a key in the configuration built before
   this source was added. A vault cannot supply the key that unlocks it, so this
   reads from the sources added before it, and the builder is built once at the
   point the source is added.
3. `options.PasswordEnvironmentVariable` — an environment variable.

`options.CredentialsFactory` overrides all three and is how a key file, a
hardware token or a secret manager is supplied:

```csharp
using Neotales.KeePass;

options.CredentialsFactory = async (_, token) =>
{
    var password = new KdbxPasswordCredential(await ReadPasswordAsync(token));
    KdbxKeyFileCredential? keyFile = null;
    try
    {
        keyFile = KdbxKeyFileCredential.FromXml(await ReadKeyFileAsync(token));
        return new KdbxCredentials(password, keyFile);
    }
    catch
    {
        keyFile?.Dispose();
        password.Dispose();
        throw;
    }
};
```

`ReadPasswordAsync` and `ReadKeyFileAsync` represent application-provided
callbacks. On success the provider owns and disposes the returned credentials
and their components; the factory must not dispose or reuse them. On failure
before the transfer, the factory disposes the components it created.

## Reading a database that is not a file

`OpenReadAsync` replaces `FilePath` for a database that lives in a vault service,
a resource, or a buffer. The stream is disposed by the provider.

## Reloading

```csharp
options.ReloadOnChange = true;
```

A `FileSystemWatcher` on the file, debounced by 250 milliseconds because a save
that replaces a file raises several events. For a database that is not a file,
`ReloadTokenFactory` supplies a change token instead, which the provider
subscribes to with `ChangeToken.OnChange`.

A reload that fails keeps the last data that loaded rather than emptying the
configuration, so a half-written file does not take an application down.
`KeePassConfigurationProvider.LastReloadError` reports the latest failure and is
cleared on successful load. `ReloadFailureHandler` receives each reload failure;
exceptions thrown by the handler are ignored. `ReadOptions` selects KDBX read
limits and is captured and validated when the provider is constructed.

## Duplicate keys

Two entries producing the same key is refused by default. A duplicate means the
vault and the application disagree about which entry a setting is, and picking
one silently is how the wrong password gets deployed. `DuplicateKeyBehavior =
LastWins` is there for a caller that has decided otherwise; the last in
depth-first document order wins.

## What ends up in the heap

`IConfiguration` is strings. Anything this provider binds is a `string` in the
application's heap, and .NET cannot wipe one. The buffers inside this package
that hold key material, a secret or a password *are* zeroed before the load
returns, and the database is disposed; what this package cannot control is the
`string` it hands to the configuration system, which is the same trade every
configuration source makes.

## Support policy

Security issues are handled as they are for the rest of this repository: report
them privately rather than in a public issue.

A binding that disagrees with what a KeePass client would show is treated as a
defect in this package.

## Licence

MIT. See [`LICENSE.md`](../../LICENSE.md).
