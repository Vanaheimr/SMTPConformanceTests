using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §4.2, §3.8: what the application around the server decides - whether a domain is
    /// its own, whether an account may send as somebody, what becomes of a message that fails
    /// DMARC - it can fail at, as a database that is away makes it. The client has its reply.
    /// </summary>
    [TestFixture]
    public sealed class ApplicationFailureTests
    {

        private const String RFC5321_4_2 = "RFC 5321 §4.2: \"Every command MUST generate exactly one reply\"; §3.8: \"An SMTP server MUST NOT intentionally close the connection under normal operational circumstances\" but after QUIT, a timeout, or a 421; §4.2.2: \"451 Requested action aborted: local error in processing\"";

        private static Exception Away()
            => new IOException("The test's application is down.");

        private sealed class FailingSubmission : IMailSubmission
        {

            public Task<SMTPRefusal?> CheckSenderAsync(String User, String EnvelopeFrom, CancellationToken CancellationToken = default)
                => EnvelopeFrom.StartsWith("throw", StringComparison.Ordinal)
                       ? throw Away()
                       : Task.FromResult<SMTPRefusal?>(null);

            public Task<SMTPRefusal?> SubmitAsync(EMailMessage Message, String User, String EnvelopeFrom, IReadOnlyList<String> EnvelopeTo, CancellationToken CancellationToken = default)
                => Task.FromResult<SMTPRefusal?>(null);

        }

        private static String Explain(HermodSmtpServerFixture Server, RawSmtpClient Client)
            => $"\n--- wire ---\n{Client.Transcript}\n--- server log ---\n{Server.Log}";

        /// <summary>
        /// The reply is a temporary failure, and the session goes on: the next command is answered.
        /// </summary>
        private static async Task ExpectTemporaryFailure(HermodSmtpServerFixture Server, RawSmtpClient Client, SmtpReply? Reply)
        {

            var next = Reply is null
                           ? null
                           : await Client.TryCommandAsync("NOOP");

            Assert.Multiple(() => {
                Assert.That(Reply?.Class,  Is.EqualTo(4),    "a temporary failure is the reply"    + Explain(Server, Client));
                Assert.That(next?.Code,    Is.EqualTo(250),  "and the session goes on after it"    + Explain(Server, Client));
            });

        }


        [TestCase("throw@hermod.test",  Category = TestCategories.KnownIssue)]
        [Property("Finding", "S-118")]
        [Description(RFC5321_4_2 + " - the application cannot say whether the account may send as this sender")]
        public async Task A_sender_check_that_fails_is_answered(String Sender)
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { EnableTls = true, MailSubmission = new FailingSubmission() });
            await using var client = await server.ConnectSignedInAsync();

            await ExpectTemporaryFailure(server, client, await client.TryCommandAsync($"MAIL FROM:<{Sender}>"));

        }


        [Test(Description = "The same application, for a sender it can say something of - a guard for S-118")]
        [Property("Finding", "S-118")]
        public async Task A_sender_check_that_works_lets_the_sender_pass()
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { EnableTls = true, MailSubmission = new FailingSubmission() });
            await using var client = await server.ConnectSignedInAsync();

            var reply = await client.TryCommandAsync("MAIL FROM:<alice@hermod.test>");

            Assert.That(reply?.Code, Is.EqualTo(250), Explain(server, client));

        }


        [TestCase("alice@away.test",    false,  Category = TestCategories.KnownIssue)]
        [TestCase("alice@hermod.test",  true)]
        [Property("Finding", "S-118")]
        [Description(RFC5321_4_2 + " - the application cannot say whether a recipient's domain is one of its own")]
        public async Task A_domain_check_that_fails_is_answered(String Recipient, Boolean Works)
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions {
                                                                                  LocalDomainCheck = domain => domain.Equals("away.test", StringComparison.OrdinalIgnoreCase)
                                                                                                                   ? throw Away()
                                                                                                                   : domain.Equals("hermod.test", StringComparison.OrdinalIgnoreCase)
                                                                              });
            await using var client = await server.ConnectAndEhloAsync();

            await client.CommandAsync("MAIL FROM:<sender@client.example>");
            var reply = await client.TryCommandAsync($"RCPT TO:<{Recipient}>");

            if (Works)
                Assert.That(reply?.Code, Is.EqualTo(250), Explain(server, client));
            else
                await ExpectTemporaryFailure(server, client, reply);

        }


        [TestCase("v=DMARC1; p=reject",  false,  Category = TestCategories.KnownIssue)]
        [TestCase("v=DMARC1; p=none",    true)]
        [Property("Finding", "S-118")]
        [Description(RFC5321_4_2 + " - the operator's own decision about a message that fails DMARC under p=reject fails")]
        public async Task A_DMARC_decision_that_fails_is_answered(String Policy, Boolean Works)
        {

            var dns = new StubDnsClient();
            dns.Answer("_dmarc.author.test", DNSResourceRecordTypes.TXT,
                       new TXT(DomainName.ParseLenient("_dmarc.author.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), Policy));

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { Dns = dns, DmarcDecision = (_, _) => throw Away() });
            await using var client = await server.ConnectAndEhloAsync();

            await client.EnvelopeAsync("news@author.test", "alice@hermod.test");
            Assert.That((await client.CommandAsync("DATA")).Code, Is.EqualTo(354), Explain(server, client));

            await client.WriteLineAsync("From: news@author.test\r\nTo: alice@hermod.test\r\nSubject: news\r\nDate: Sat, 2 Jan 2027 12:00:00 +0000\r\nMessage-ID: <1@author.test>\r\n\r\nnews\r\n.");
            var reply = await client.TryReadReplyAsync();

            if (Works)
                Assert.That(reply?.Code, Is.EqualTo(250), Explain(server, client));
            else
                await ExpectTemporaryFailure(server, client, reply);

        }

    }

}
