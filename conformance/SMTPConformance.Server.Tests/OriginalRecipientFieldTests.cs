using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The Original-Recipient field of a delivered message (RFC 8098 §2.3), made of an ORCPT of the
    /// UTF-8 address type (RFC 6533 §3): in a message that is internationalized the address is in
    /// UTF-8, and in one that is not, in its 7-bit form.
    /// </summary>
    [TestFixture]
    public sealed class OriginalRecipientFieldTests : HermodServerTestBase
    {

        #region K-25: the address in UTF-8

        [TestCase(" SMTPUTF8", @"utf-8;j\x{F6}rg@example.net",         "utf-8;jörg@example.net",          Category = TestCategories.KnownIssue, TestName = "The Original-Recipient of an SMTPUTF8 message is in UTF-8: one in unitext encoding")]
        [TestCase(" SMTPUTF8", @"utf-8;\x{5F20}\x{4E09}@example.net",  "utf-8;张三@example.net",           Category = TestCategories.KnownIssue, TestName = "The Original-Recipient of an SMTPUTF8 message is in UTF-8: characters beyond Latin-1")]
        [TestCase(" SMTPUTF8",  "utf-8;jörg@example.net",              "utf-8;jörg@example.net",                                                TestName = "The Original-Recipient of an SMTPUTF8 message is in UTF-8: one that came in UTF-8")]
        [TestCase("",          @"utf-8;j\x{F6}rg@example.net",        @"utf-8;j\x{F6}rg@example.net",                                          TestName = "The Original-Recipient of a message without SMTPUTF8 stays in its 7-bit form")]
        [TestCase(" SMTPUTF8",  "rfc822;joerg+2Ba@example.net",        "rfc822;joerg+a@example.net",                                            TestName = "The Original-Recipient of an SMTPUTF8 message: the type rfc822 is xtext")]
        [Property("Finding", "K-25")]
        [Description("RFC 6533 §5: \"When generating an \"Original-Recipient:\" header field, a delivery agent writing a UTF-8 header message in native format SHOULD convert the utf-8-addr-xtext or the utf-8-addr-unitext form of a UTF-8 address type in the ORCPT parameter to the corresponding utf-8-address form\" - a SHOULD; §3: the utf-8-address form \"MUST NOT be used\" in \"a 7-bit transport environment\"")]
        public async Task The_Original_Recipient_is_the_address_of_the_ORCPT(String Parameter, String Orcpt, String Expected)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker     = Marker();
            var mail       = await client.CommandAsync($"MAIL FROM:<sender@client.example>{Parameter}");
            var rcpt       = await client.CommandAsync($"RCPT TO:<alice@hermod.test> ORCPT={Orcpt}");
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "x"));

            Assert.That(new[] { mail.Code, rcpt.Code, final?.Code },  Is.EqualTo(new Int32?[] { 250, 250, 250 }),  Explain(client));

            var stored     = await Server.Storage.WaitForMarkerAsync(marker);
            var fields     = (stored?.Raw ?? "").Split("\r\n\r\n")[0].Split("\r\n").Where(line => line.StartsWith("Original-Recipient:", StringComparison.OrdinalIgnoreCase)).ToArray();

            Assert.That(fields, Is.EqualTo(new[] { "Original-Recipient: " + Expected }), stored?.Raw + Explain(client));

        }

        #endregion

    }

}
