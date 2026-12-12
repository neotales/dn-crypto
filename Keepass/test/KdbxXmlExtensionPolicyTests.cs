namespace Neotales.KeePass.Tests
{

    public class KdbxXmlExtensionPolicyTests
    {
        [Fact]
        public void Extension_policy_defaults_to_rejecting_unknown_data()
        {
            var options = new KdbxXmlReadOptions();

            Assert.Equal(KdbxXmlExtensionPolicy.Reject, options.ExtensionPolicy);
        }

        [Fact]
        public void Extension_policy_can_require_lossless_preservation()
        {
            var options = new KdbxXmlReadOptions
            {
                ExtensionPolicy = KdbxXmlExtensionPolicy.PreserveForLosslessSave,
            };

            Assert.Equal(KdbxXmlExtensionPolicy.PreserveForLosslessSave, options.ExtensionPolicy);
        }

        [Fact]
        public void Preservation_policy_marks_a_database_as_not_safe_to_save()
        {
            var context = new KdbxXmlContext(
                KdbxReadOptions.Default,
                xmlOptions: new KdbxXmlReadOptions
                {
                    ExtensionPolicy = KdbxXmlExtensionPolicy.PreserveForLosslessSave,
                });
            var database = new KeePassDatabase();

            context.HandleUnknownExtension(database, "Entry/PluginData");

            Assert.False(database.FormatState.CanSaveLosslessly);
            Assert.Single(database.FormatState.SaveBlockers);
        }
    }
}
