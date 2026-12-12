using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Primitives;

using Neotales.KeePass;

namespace Neotales.Extensions.Configuration.KeePass.Tests
{

    public class KeePassConfigurationProviderTests
    {

        /// <summary>
        /// The master password the provider opens the test database with. The
        /// entry's own <c>Password</c> field holds a different value, because
        /// these tests are mostly about the difference between the two.
        /// </summary>
        private const string MasterPassword = "example-master-password";

        /// <summary>
        /// A master password that is deliberately not the right one, for the
        /// precedence and for the must-not-be-used tests.
        /// </summary>
        private const string WrongMasterPassword = "example-wrong-master-password";

        /// <summary>
        /// The stored secret a test entry carries, which is the value the
        /// provider is expected to publish.
        /// </summary>
        private const string EntryPassword = "secret";

        [Fact]
        public async Task File_source_maps_root_relative_entry_fields()
        {
            var path = Path.GetTempFileName();
            try
            {
                var databaseBytes = await CreateDatabaseAsync(database =>
                {
                    var entry = database.AddGroup("Production").AddGroup("Payments").AddEntry("Stripe");
                    entry.UserName = "account";
                    entry.Password = EntryPassword;
                    entry.Url = "https://stripe.test";
                    entry.Set("ApiKey", "key");
                });
                await File.WriteAllBytesAsync(
                    path,
                    databaseBytes,
                    TestContext.Current.CancellationToken);

                var configuration = new ConfigurationBuilder().AddKeePass(options =>
                {
                    options.FilePath = path;
                    options.Password = MasterPassword;
                    options.IncludeUserName = true;
                }).Build();

                Assert.Equal("account", configuration["Production:Payments:Stripe:UserName"]);
                Assert.Equal(EntryPassword, configuration["Production:Payments:Stripe:Password"]);
                Assert.Equal("https://stripe.test", configuration["Production:Payments:Stripe:URL"]);
                Assert.Equal("key", configuration["Production:Payments:Stripe:ApiKey"]);
                Assert.Null(configuration["Root:Production:Payments:Stripe:Password"]);
                Assert.Null(configuration["Production:Payments:Stripe:Title"]);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public async Task Provider_disposes_the_loaded_database()
        {
            ProtectedValue? captured = null;
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddEntry("Api").Password = EntryPassword;
            });

            var configuration = new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.Password = MasterPassword;
                options.ConfigureEntryValues = (entry, values) =>
                {
                    captured = entry.Fields
                        .Single(field => field.Key == "Password")
                        .Value;
                };
            }).Build();

            Assert.Equal(EntryPassword, configuration["Api:Password"]);
            Assert.NotNull(captured);
            Assert.True(captured.IsDisposed);
        }

        [Fact]
        public async Task Provider_disposes_the_database_when_entry_projection_fails()
        {
            ProtectedValue? captured = null;
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddEntry("Api").Password = EntryPassword;
            });

            Assert.ThrowsAny<Exception>(() => new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.Password = MasterPassword;
                options.ConfigureEntryValues = (entry, values) =>
                {
                    captured = entry.Fields
                        .Single(field => field.Key == "Password")
                        .Value;
                    throw new InvalidOperationException("projection failed");
                };
            }).Build());

            Assert.NotNull(captured);
            Assert.True(captured.IsDisposed);
        }

        [Fact]
        public async Task Stream_source_filters_with_custom_path_options()
        {
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddGroup("Production").AddGroup("Payments").AddEntry("Stripe").Password = "live";
                database.AddGroup("Development").AddEntry("Local").Password = "dev";
            });

            var configuration = new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.Password = MasterPassword;
                options.EntryPathPrefix = "production:payments";
                options.PathOptions = new KeePassPathOptions { Delimiter = ':' };
            }).Build();

            Assert.Equal("live", configuration["Production:Payments:Stripe:Password"]);
            Assert.Null(configuration["Development:Local:Password"]);
        }

        [Fact]
        public async Task Entry_projection_controls_values_and_username_is_opt_in()
        {
            var bytes = await CreateDatabaseAsync(database =>
            {
                var entry = database.AddGroup("Production").AddEntry("Api");
                entry.UserName = "account";
                entry.Password = EntryPassword;
                entry.Url = "https://api.test";
            });

            var configuration = new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.Password = MasterPassword;
                options.IncludeUserName = true;
                options.ConfigureEntryValues = (entry, values) =>
                {
                    values.Remove("Password");
                    values.Remove("URL");
                    values["Endpoint"] = entry.Url;
                };
            }).Build();

            Assert.Equal("account", configuration["Production:Api:username"]);
            Assert.Equal("https://api.test", configuration["Production:Api:Endpoint"]);
            Assert.Null(configuration["Production:Api:Password"]);
            Assert.Null(configuration["Production:Api:URL"]);
        }

        [Fact]
        public async Task Duplicate_keys_throw_by_default_and_can_last_win()
        {
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddGroup("Environment").AddEntry("Api").Password = "first";
                database.AddGroup("Environment").AddEntry("Api").Password = "last";
            });

            Assert.Throws<InvalidOperationException>(() => new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.Password = MasterPassword;
            }).Build());

            var configuration = new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.Password = MasterPassword;
                options.DuplicateKeyBehavior = KeePassDuplicateKeyBehavior.LastWins;
            }).Build();

            Assert.Equal("last", configuration["Environment:Api:Password"]);
        }

        [Fact]
        public void Optional_missing_file_loads_an_empty_provider()
        {
            var path = Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N"));
            var configuration = new ConfigurationBuilder().AddKeePass(options =>
            {
                options.FilePath = path;
                options.Password = MasterPassword;
                options.Optional = true;
            }).Build();

            Assert.Null(configuration["Missing"]);
        }

        [Fact]
        public async Task Stream_is_disposed_after_load_failure()
        {
            var stream = new TrackingStream([1, 2, 3]);

            await Assert.ThrowsAnyAsync<Exception>(() => Task.Run(() => new ConfigurationBuilder()
                .AddKeePass(options =>
                {
                    options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(stream);
                    options.Password = MasterPassword;
                })
                .Build()));

            Assert.True(stream.IsDisposed);
        }

        [Fact]
        public async Task Change_reload_reports_failure_and_recovers_even_when_handler_throws()
        {
            var good = await CreateDatabaseAsync(database => database.AddEntry("Api").Password = "value");
            var bytes = good;
            var tokenSource = new CancellationTokenSource();
            var failures = 0;
            var options = new KeePassConfigurationOptions
            {
                OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes)),
                Password = MasterPassword,
                ReloadTokenFactory = () => new CancellationChangeToken(tokenSource.Token),
                ReloadFailureHandler = _ =>
                {
                    failures++;
                    throw new InvalidOperationException("synthetic handler failure");
                },
            };
            using var provider = new KeePassConfigurationProvider(options);
            provider.Load();
            bytes = [1, 2, 3];
            var previous = tokenSource;
            tokenSource = new CancellationTokenSource();
            previous.Cancel();
            Assert.NotNull(provider.LastReloadError);
            Assert.Equal(1, failures);
            Assert.True(provider.TryGet("Api:Password", out var lastGood));
            Assert.Equal("value", lastGood);
            bytes = good;
            previous = tokenSource;
            tokenSource = new CancellationTokenSource();
            previous.Cancel();
            Assert.Null(provider.LastReloadError);
            Assert.True(provider.TryGet("Api:Password", out var recovered));
            Assert.Equal("value", recovered);
        }

        [Fact]
        public async Task Provider_captures_and_validates_read_options()
        {
            var good = await CreateDatabaseAsync(database => database.AddEntry("Api").Password = "value");
            var options = new KeePassConfigurationOptions
            {
                OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(good)),
                Password = MasterPassword,
                ReadOptions = new KdbxReadOptions { MaxInputBytes = 68 },
            };
            using var provider = new KeePassConfigurationProvider(options);
            options.ReadOptions = null;
            Assert.Throws<KdbxFormatException>(provider.Load);
            options.ReadOptions = new KdbxReadOptions { MaxInputBytes = 0 };
            Assert.Throws<ArgumentOutOfRangeException>(() => new KeePassConfigurationProvider(options));
        }

        [Fact]
        public async Task Read_limit_failure_on_reload_is_visible_and_retains_data()
        {
            var good = await CreateDatabaseAsync(database => database.AddEntry("Api").Password = "value");
            var bytes = good;
            var tokenSource = new CancellationTokenSource();
            var options = new KeePassConfigurationOptions
            {
                OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes)),
                Password = MasterPassword,
                ReadOptions = new KdbxReadOptions { MaxInputBytes = good.Length + 1 },
                ReloadTokenFactory = () => new CancellationChangeToken(tokenSource.Token),
            };
            using var provider = new KeePassConfigurationProvider(options);
            provider.Load();
            bytes = new byte[good.Length + 2];
            var previous = tokenSource;
            tokenSource = new CancellationTokenSource();
            previous.Cancel();
            var error = Assert.IsType<KdbxFormatException>(provider.LastReloadError);
            Assert.Equal(KdbxFailureKind.ResourceLimit, error.Kind);
            Assert.True(provider.TryGet("Api:Password", out var value));
            Assert.Equal("value", value);
        }

        [Fact]
        public async Task Failed_reload_preserves_previously_loaded_data()
        {
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddGroup("Production").AddEntry("Api").Password = EntryPassword;
            });
            var firstLoad = true;
            var source = new KeePassConfigurationSource(new KeePassConfigurationOptions
            {
                OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(firstLoad ? bytes : [1, 2, 3])),
                Password = MasterPassword,
            });
            var provider = Assert.IsType<KeePassConfigurationProvider>(
                source.Build(new ConfigurationBuilder()));

            provider.Load();
            firstLoad = false;
            Assert.ThrowsAny<Exception>(provider.Load);

            Assert.True(provider.TryGet("Production:Api:Password", out var value));
            Assert.Equal(EntryPassword, value);
        }

        [Fact]
        public async Task File_source_reloads_after_an_atomic_replace()
        {
            var path = Path.GetTempFileName();
            try
            {
                var firstDatabase = await CreateDatabaseAsync(database =>
                {
                    database.AddEntry("Api").Password = "first";
                });
                await ReplaceFileAsync(path, firstDatabase);
                var configuration = new ConfigurationBuilder().AddKeePass(options =>
                {
                    options.FilePath = path;
                    options.Password = MasterPassword;
                    options.ReloadOnChange = true;
                }).Build();
                var reloaded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = ChangeToken.OnChange(configuration.GetReloadToken, () => reloaded.TrySetResult());

                var secondDatabase = await CreateDatabaseAsync(database =>
                {
                    database.AddEntry("Api").Password = "second";
                });
                await ReplaceFileAsync(path, secondDatabase);

                await reloaded.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
                Assert.Equal("second", configuration["Api:Password"]);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public async Task File_reload_failure_preserves_data_and_a_later_change_recovers()
        {
            var path = Path.GetTempFileName();
            try
            {
                var firstDatabase = await CreateDatabaseAsync(database =>
                {
                    database.AddEntry("Api").Password = "first";
                });
                await ReplaceFileAsync(path, firstDatabase);
                var configuration = new ConfigurationBuilder().AddKeePass(options =>
                {
                    options.FilePath = path;
                    options.Password = MasterPassword;
                    options.ReloadOnChange = true;
                }).Build();
                var reloaded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                using var registration = ChangeToken.OnChange(configuration.GetReloadToken, () => reloaded.TrySetResult());

                await ReplaceFileAsync(path, [1, 2, 3]);
                await Task.Delay(TimeSpan.FromSeconds(1), TestContext.Current.CancellationToken);

                Assert.False(reloaded.Task.IsCompleted);
                Assert.Equal("first", configuration["Api:Password"]);

                var secondDatabase = await CreateDatabaseAsync(database =>
                {
                    database.AddEntry("Api").Password = "second";
                });
                await ReplaceFileAsync(path, secondDatabase);

                await reloaded.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
                Assert.Equal("second", configuration["Api:Password"]);
            }
            finally
            {
                File.Delete(path);
            }
        }

        [Fact]
        public async Task Stream_source_reloads_only_when_its_change_token_signals()
        {
            var first = await CreateDatabaseAsync(database =>
            {
                database.AddEntry("Api").Password = "first";
            });
            var second = await CreateDatabaseAsync(database =>
            {
                database.AddEntry("Api").Password = "second";
            });
            var bytes = first;
            var opens = 0;
            var tokenSource = new CancellationTokenSource();
            var configuration = new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ =>
                {
                    opens++;
                    return ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                };
                options.Password = MasterPassword;
                options.ReloadTokenFactory = () => new CancellationChangeToken(tokenSource.Token);
            }).Build();
            var reloaded = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            using var registration = ChangeToken.OnChange(configuration.GetReloadToken, () => reloaded.TrySetResult());

            await Task.Delay(TimeSpan.FromMilliseconds(500), TestContext.Current.CancellationToken);
            Assert.Equal(1, opens);

            bytes = second;
            var previousTokenSource = tokenSource;
            tokenSource = new CancellationTokenSource();
            previousTokenSource.Cancel();

            await reloaded.Task.WaitAsync(TimeSpan.FromSeconds(10), TestContext.Current.CancellationToken);
            Assert.Equal(2, opens);
            Assert.Equal("second", configuration["Api:Password"]);
        }

        [Fact]
        public void Source_requires_exactly_one_input()
        {
            Assert.Throws<ArgumentException>(() => new KeePassConfigurationSource(
                new KeePassConfigurationOptions()));
            Assert.Throws<ArgumentException>(() => new KeePassConfigurationSource(
                new KeePassConfigurationOptions
                {
                    FilePath = "vault.kdbx",
                    OpenReadAsync = _ => ValueTask.FromResult<Stream>(Stream.Null),
                }));
        }

        [Fact]
        public void Source_rejects_reload_triggers_for_the_wrong_source_type()
        {
            Assert.Throws<ArgumentException>(() => new KeePassConfigurationSource(
                new KeePassConfigurationOptions
                {
                    OpenReadAsync = _ => ValueTask.FromResult<Stream>(Stream.Null),
                    ReloadOnChange = true,
                }));
            Assert.Throws<ArgumentException>(() => new KeePassConfigurationSource(
                new KeePassConfigurationOptions
                {
                    FilePath = "vault.kdbx",
                    ReloadTokenFactory = () => new CancellationChangeToken(CancellationToken.None),
                }));
        }

        [Fact]
        public async Task Password_configuration_key_uses_configuration_before_the_provider()
        {
            var variable = $"KEEPASS_TEST_{Guid.NewGuid():N}";
            Environment.SetEnvironmentVariable(variable, WrongMasterPassword);
            const string notTheMasterPassword = "example-not-the-master-password";
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddEntry("Bootstrap").Password = notTheMasterPassword;
                database.AddEntry("Api").Password = EntryPassword;
            });

            try
            {
                var configuration = new ConfigurationBuilder()
                    .AddInMemoryCollection(new Dictionary<string, string?>
                    {
                        ["Bootstrap:Password"] = MasterPassword,
                    })
                    .AddKeePass(options =>
                    {
                        options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                        options.PasswordConfigurationKey = "Bootstrap:Password";
                        options.PasswordEnvironmentVariable = variable;
                    })
                    .Build();

                Assert.Equal(EntryPassword, configuration["Api:Password"]);
                Assert.Equal(notTheMasterPassword, configuration["Bootstrap:Password"]);
            }
            finally
            {
                Environment.SetEnvironmentVariable(variable, null);
            }
        }

        [Fact]
        public async Task Password_environment_variable_opens_the_database()
        {
            var variable = $"KEEPASS_TEST_{Guid.NewGuid():N}";
            Environment.SetEnvironmentVariable(variable, MasterPassword);
            try
            {
                var bytes = await CreateDatabaseAsync(database =>
                {
                    database.AddEntry("Api").Password = EntryPassword;
                });

                var configuration = new ConfigurationBuilder().AddKeePass(options =>
                {
                    options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                    options.PasswordEnvironmentVariable = variable;
                }).Build();

                Assert.Equal(EntryPassword, configuration["Api:Password"]);
            }
            finally
            {
                Environment.SetEnvironmentVariable(variable, null);
            }
        }

        [Fact]
        public async Task Credentials_factory_has_precedence_and_is_disposed()
        {
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddEntry("Api").Password = EntryPassword;
            });
            var provider = new TrackingCredentialProvider(MasterPassword);
            var factoryCalls = 0;

            var configuration = new ConfigurationBuilder().AddKeePass(options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.CredentialsFactory = (_, _) =>
                {
                    factoryCalls++;
                    return ValueTask.FromResult(new KdbxCredentials(null, provider));
                };
                options.Password = WrongMasterPassword;
                options.PasswordConfigurationKey = "Missing";
                options.PasswordEnvironmentVariable = "KEEPASS_NOT_SET";
            }).Build();

            Assert.Equal(EntryPassword, configuration["Api:Password"]);
            Assert.Equal(1, factoryCalls);
            Assert.True(provider.IsDisposed);
        }

        [Fact]
        public async Task Direct_password_has_precedence_over_other_password_sources()
        {
            var variable = $"KEEPASS_TEST_{Guid.NewGuid():N}";
            Environment.SetEnvironmentVariable(variable, WrongMasterPassword);
            try
            {
                var bytes = await CreateDatabaseAsync(database =>
                {
                    database.AddEntry("Api").Password = EntryPassword;
                });

                var configuration = new ConfigurationBuilder()
                    .AddInMemoryCollection(new Dictionary<string, string?> { ["Password"] = WrongMasterPassword })
                    .AddKeePass(options =>
                    {
                        options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                        options.Password = MasterPassword;
                        options.PasswordConfigurationKey = "Password";
                        options.PasswordEnvironmentVariable = variable;
                    })
                    .Build();

                Assert.Equal(EntryPassword, configuration["Api:Password"]);
            }
            finally
            {
                Environment.SetEnvironmentVariable(variable, null);
            }
        }

        [Fact]
        public async Task Cancellation_is_passed_to_the_credentials_factory_and_disposes_the_stream()
        {
            var stream = new TrackingStream([]);
            using var cancellation = new CancellationTokenSource();
            var source = new KeePassConfigurationSource(new KeePassConfigurationOptions
            {
                OpenReadAsync = _ =>
                {
                    cancellation.Cancel();
                    return ValueTask.FromResult<Stream>(stream);
                },
                CredentialsFactory = (_, cancellationToken) =>
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    return ValueTask.FromResult(new KdbxCredentials(
                        new KdbxPasswordCredential(MasterPassword.AsSpan())));
                },
            });
            var provider = Assert.IsType<KeePassConfigurationProvider>(
                source.Build(new ConfigurationBuilder()));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => provider.LoadAsync(cancellation.Token));
            Assert.True(stream.IsDisposed);
        }

        [Fact]
        public async Task Service_collection_helper_adds_the_source_to_the_supplied_configuration()
        {
            var bytes = await CreateDatabaseAsync(database =>
            {
                database.AddEntry("Api").Password = EntryPassword;
            });
            var services = new ServiceCollection();
            var configuration = new ConfigurationManager();

            var returned = services.AddKeePassConfiguration(
                configuration,
                options =>
            {
                options.OpenReadAsync = _ => ValueTask.FromResult<Stream>(new MemoryStream(bytes));
                options.Password = MasterPassword;
            });

            Assert.Same(services, returned);
            Assert.Equal(EntryPassword, configuration["Api:Password"]);
        }

        private static async Task<byte[]> CreateDatabaseAsync(Action<KeePassDatabase> configure)
        {
            var database = new KeePassDatabase();
            configure(database);
            await using var stream = new MemoryStream();
            await KdbxFile.SaveAsync(database, stream, MasterPassword.AsMemory(), 10);
            return stream.ToArray();
        }

        private static async Task ReplaceFileAsync(string path, byte[] bytes)
        {
            var temporaryPath = Path.Combine(Path.GetDirectoryName(path)!, $".{Path.GetFileName(path)}.{Guid.NewGuid():N}.tmp");
            await File.WriteAllBytesAsync(temporaryPath, bytes);
            File.Move(temporaryPath, path, overwrite: true);
        }

        private sealed class TrackingStream : MemoryStream
        {
            public TrackingStream(byte[] buffer)
                : base(buffer, writable: false)
            {
            }

            public bool IsDisposed
            {
                get; private set;
            }

            protected override void Dispose(bool disposing)
            {
                this.IsDisposed = true;
                base.Dispose(disposing);
            }
        }

        private sealed class TrackingCredentialProvider : IKdbxCredentialProvider, IDisposable
        {
            private readonly KdbxPasswordCredential password;

            public TrackingCredentialProvider(string password)
            {
                this.password = new KdbxPasswordCredential(password.AsSpan());
            }

            public bool IsDisposed
            {
                get; private set;
            }

            public ValueTask<byte[]> GetKeyComponentAsync(CancellationToken cancellationToken = default)
            {
                cancellationToken.ThrowIfCancellationRequested();
                return ValueTask.FromResult(this.password.GetKeyComponent());
            }

            public void Dispose()
            {
                this.IsDisposed = true;
                this.password.Dispose();
            }
        }
    }
}
