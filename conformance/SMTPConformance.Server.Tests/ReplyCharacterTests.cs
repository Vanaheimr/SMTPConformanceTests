using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The characters of a reply: ASCII (RFC 5321 §4.2, textstring), and with SMTPUTF8 as well. RFC
    /// 6531 §3.7.4 permits UTF-8 in the address of a 251 or 551, and in the reply to a VRFY or EXPN
    /// that has the SMTPUTF8 parameter - in nothing else, whatever the client wrote in its command.
    /// </summary>
    [TestFixture]
    public sealed class ReplyCharacterTests : HermodServerTestBase
    {

        #region Setup

        private sealed class Mailboxes : IRecipientValidator
        {
            public Task<RecipientCheck> CheckAsync(String recipient, CancellationToken ct = default)

                => Task.FromResult(recipient.Split('@')[0] switch {
                                       "voll"    => RecipientCheck.Unknown,
                                       "größe"   => RecipientCheck.Full,
                                       "jürgen"  => RecipientCheck.Unknown,
                                       _         => RecipientCheck.Accept
                                   });
        }

        protected override HermodSmtpServerFixtureOptions Options
            => new() { RecipientValidator = new Mailboxes(), RejectOnDmarcPolicy = true };

        private void Publish(String Name, String Text)
            => Server.Dns.Answer(Name, DNSResourceRecordTypes.TXT,
                                 new TXT(DNSServiceName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), Text));

        private static Boolean IsAscii(SmtpReply Reply)
            => Reply.RawLines.All(line => line.All(c => c < 0x80));

        #endregion


        #region S-107: a reply with UTF-8 in it

        [TestCase("MAIL FROM:<sender@client.example> SMTPUTF8", "RCPT TO:<jürgen@hermod.test>",        550, Category = TestCategories.KnownIssue, TestName = "A reply is ASCII: an unknown mailbox in UTF-8")]
        [TestCase("MAIL FROM:<sender@client.example> SMTPUTF8", "RCPT TO:<größe@hermod.test>",         452, Category = TestCategories.KnownIssue, TestName = "A reply is ASCII: a full mailbox in UTF-8")]
        [TestCase("MAIL FROM:<sender@client.example>",          "RCPT TO:<alice@hermod.test> GRÖßE=1", 501, Category = TestCategories.KnownIssue, TestName = "A reply is ASCII: a parameter of RCPT in UTF-8")]
        [TestCase("RSET",                                       "MAIL FROM:<a@client.example> GRÖßE=1", 501, Category = TestCategories.KnownIssue, TestName = "A reply is ASCII: a parameter of MAIL in UTF-8")]
        [TestCase("MAIL FROM:<sender@client.example> SMTPUTF8", "RCPT TO:<voll@hermod.test>",          550, TestName = "A reply is ASCII: an unknown mailbox in ASCII")]
        [TestCase("MAIL FROM:<sender@client.example> SMTPUTF8", "RCPT TO:<jörg@elsewhere.example>",    550, TestName = "A reply is ASCII: relaying to UTF-8 refused")]
        [TestCase("MAIL FROM:<sender@client.example>",          "RCPT TO:<jörg@hermod.test>",          0,   TestName = "A reply is ASCII: a recipient in UTF-8 without SMTPUTF8")]
        [TestCase("RSET",                                       "MAIL FROM:<a@client.example> SIZE=ä", 501, TestName = "A reply is ASCII: a SIZE that is no number")]
        [TestCase("RSET",                                       "VRFY jörg",                           0,   TestName = "A reply is ASCII: VRFY of a name in UTF-8 without SMTPUTF8")]
        [TestCase("RSET",                                       "GRÖßE",                               500, TestName = "A reply is ASCII: an unknown command in UTF-8")]
        [Property("Finding", "S-107")]
        [Description("RFC 6531 §3.7.4.2: \"this extension does not permit the use of UTF-8 strings for any other purposes. SMTPUTF8-aware SMTP servers MUST NOT include non-ASCII characters in replies except in the limited cases specifically permitted in this section\" - the address of a 251 or 551, and the reply to a VRFY or EXPN with SMTPUTF8; RFC 5321 §4.2: textstring = 1*(%d09 / %d32-126)")]
        public async Task A_reply_is_ASCII(String Before, String Command, Int32 Code)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var before = await client.CommandAsync(Before);
            var reply  = await client.CommandAsync(Command);

            Assert.That(before.Code, Is.EqualTo(250), Explain(client));
            if (Code > 0)
                Assert.That(reply.Code, Is.EqualTo(Code), Explain(client));
            Assert.That(IsAscii(reply), Is.True, Explain(client));

        }


        [TestCase("spf",   Category = TestCategories.KnownIssue, TestName = "A reply is ASCII: a message refused by SPF, of a sender domain in U-labels")]
        [TestCase("dmarc",                                       TestName = "A reply is ASCII: a message refused by DMARC, of an author domain in U-labels")]
        [Property("Finding", "S-107")]
        [Description("RFC 6531 §3.7.4.2: \"SMTPUTF8-aware SMTP servers MUST NOT include non-ASCII characters in replies except in the limited cases specifically permitted in this section\"")]
        public async Task The_reply_to_a_message_refused_by_policy_is_ASCII(String By)
        {

            Publish("xn--bcher-kva.test",        By == "spf"   ? "v=spf1 -all" : "v=spf1 ?all");
            Publish("_dmarc.xn--bcher-kva.test", By == "dmarc" ? "v=DMARC1; p=reject" : "v=DMARC1; p=none");

            await using var client = await Server.ConnectAndEhloAsync();

            var mail        = await client.CommandAsync("MAIL FROM:<news@bücher.test> SMTPUTF8");
            var rcpt        = await client.CommandAsync("RCPT TO:<alice@hermod.test>");
            var (_, final)  = await client.DataAsync(RawSmtpClientExtensions.Message("news@bücher.test", "alice@hermod.test", Marker(), "x"));

            Assert.That(new[] { mail.Code, rcpt.Code },  Is.EqualTo(new[] { 250, 250 }),  Explain(client));
            Assert.That(final?.Code,                     Is.EqualTo(550),                 Explain(client));
            Assert.That(IsAscii(final!),                 Is.True,                         Explain(client));

        }

        #endregion

    }

}
