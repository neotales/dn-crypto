namespace Neotales.KeePass.Tests
{

    public class KeePassSecretsTests
    {
        [Fact]
        public void Protected_value_reads_bytes_and_characters_without_retaining_plaintext()
        {
            using var value = ProtectedValue.FromText("secret", true);
            var bytes = new byte[value.Length];
            Span<char> characters = stackalloc char[6];

            Assert.Equal(value.Length, value.ReadBytes(bytes));
            Assert.Equal(6, value.ReadChars(characters));
            Assert.Equal("secret"u8.ToArray(), bytes);
            Assert.Equal("secret", characters.ToString());
            Assert.Equal("secret"u8.ToArray(), value.RevealBytes());
            Assert.Equal("secret".ToCharArray(), value.RevealChars());
        }

        [Fact]
        public void Protected_values_copy_input_and_zero_data_on_disposal()
        {
            byte[] source = [1, 2, 3];
            var value = ProtectedValue.FromBytes(source, true);
            source[0] = 9;
            Span<byte> copied = stackalloc byte[3];

            value.CopyTo(copied);
            Assert.Equal([1, 2, 3], copied.ToArray());
            Assert.True(value.IsProtected);

            value.Dispose();
            Assert.True(value.IsDisposed);
            Assert.Throws<ObjectDisposedException>(value.RevealText);
        }

        [Fact]
        public void Binary_pool_owns_records_and_attachments_can_share_them()
        {
            using var pool = new KeePassBinaryPool();
            var binary = pool.Add([4, 5, 6], true);
            var first = new KeePassEntry().AddAttachment("first.txt", binary);
            var second = new KeePassEntry().AddAttachment("second.txt", binary);
            Span<byte> copied = stackalloc byte[3];

            binary.CopyTo(copied);
            Assert.Same(first.Binary, second.Binary);
            Assert.Equal([4, 5, 6], copied.ToArray());
            Assert.True(binary.IsProtected);
        }

        [Fact]
        public void History_fields_clone_their_protected_value()
        {
            var entry = new KeePassEntry { Password = "first" };
            var snapshot = entry.AddHistorySnapshot();
            entry.Password = "second";

            Assert.Equal("first", snapshot.Password);
            Assert.Equal("second", entry.Password);
            Assert.NotSame(entry.Fields[0].Value, snapshot.Fields[0].Value);
        }

        [Fact]
        public void GetProtected_Returns_Password_Without_String_Property()
        {
            var entry = new KeePassEntry();
            using var secret = ProtectedValue.FromText("wrapped", true);
            entry.Set("Password", secret);

            var protectedValue = entry.GetProtected("Password");
            Assert.Same(secret, protectedValue);
            Assert.Equal("wrapped", protectedValue!.RevealText());
            Assert.Null(entry.GetProtected("missing"));
        }
    }
}
