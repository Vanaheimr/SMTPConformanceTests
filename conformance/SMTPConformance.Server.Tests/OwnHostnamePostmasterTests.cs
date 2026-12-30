using NUnit.Framework;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// S-87: the postmaster at the server's own name. RFC 5321 §4.5.1: "Any system that includes an
    /// SMTP server supporting mail relaying or delivery MUST support the reserved mailbox
    /// "postmaster" as a case-insensitive local name", and "RCPT commands that specify a mailbox for
    /// postmaster at any of the domains for which the SMTP server provides mail service, as well as
    /// the special case of "RCPT TO:&lt;Postmaster&gt;" (with no domain specification), MUST be
    /// supported". The server of these tests is mx.hermod.test - in its greeting, its EHLO reply and
    /// its Received fields -, and takes "RCPT TO:&lt;Postmaster&gt;" for postmaster@mx.hermod.test:
    /// that is the address it stores the message for. Its local domains are hermod.test and
    /// localhost; its own name is none of them.
    /// </summary>
    [TestFixture]
    public sealed class OwnHostnamePostmasterTests : HermodServerTestBase
    {

        private static IEnumerable<TestCaseData> OwnPostmasters()
        {

            TestCaseData Case(String Recipient, String Why)
                => new TestCaseData(Recipient).SetName($"{Recipient} ({Why})")
                                              .SetProperty("Finding", "S-87");

            yield return Case("postmaster@mx.hermod.test",  "the postmaster at the server's own name");
            yield return Case("PostMaster@MX.Hermod.Test",  "the same, in other case");

        }

        private static IEnumerable<TestCaseData> Postmasters()
        {

            TestCaseData Case(String Recipient, String Why)
                => new TestCaseData(Recipient).SetName($"{Recipient} ({Why})")
                                              .SetProperty("Finding", "S-87");

            yield return Case("Postmaster",                 "without a domain - taken for postmaster@mx.hermod.test");
            yield return Case("postmaster@hermod.test",     "at a local domain");

        }


        [TestCaseSource(nameof(OwnPostmasters))]
        [Description("RFC 5321 §4.5.1: postmaster \"at any of the domains for which the SMTP server provides mail service\" MUST be supported - the server takes \"RCPT TO:<Postmaster>\" for postmaster@ its own name, and stores mail for that address: written out, it is the same postmaster, not a relay recipient to be refused")]
        public async Task The_postmaster_at_the_servers_own_name_is_its_own(String Recipient)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", Recipient);
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", Recipient, marker, "x"));

            Assert.Multiple(async () => {
                Assert.That(rcpts[0].Code,                                    Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Code,                                      Is.EqualTo(250),  Explain(client));
                Assert.That(await Server.Storage.WaitForMarkerAsync(marker),  Is.Not.Null,      "stored");
                Assert.That(Server.Queue.Queued.SelectMany(mail => mail.EnvelopeTo), Does.Not.Contain(Recipient), "not queued for relay");
            });

        }


        [TestCaseSource(nameof(Postmasters))]
        [Description("RFC 5321 §4.5.1, §4.1.1.3: \"RCPT TO:<Postmaster>\" and the postmaster at a local domain are taken and stored (guards for S-87)")]
        public async Task The_postmaster_without_a_domain_and_at_a_local_domain_is_taken(String Recipient)
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", Recipient);
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "postmaster@hermod.test", marker, "x"));

            Assert.Multiple(async () => {
                Assert.That(rcpts[0].Code,                                    Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Code,                                      Is.EqualTo(250),  Explain(client));
                Assert.That(await Server.Storage.WaitForMarkerAsync(marker),  Is.Not.Null,      "stored");
            });

        }

    }


    /// <summary>
    /// S-87 for a server that relays for every client: a message to the postmaster at its own name
    /// is stored, not queued to be sent to the MX hosts of that name - the server itself.
    /// </summary>
    [TestFixture]
    public sealed class OwnHostnamePostmasterRelayTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { RequireAuthForRelay = false };


        [Test(Description = "RFC 5321 §4.5.1: the postmaster at the server's own name is a local name of the server - a server that relays stores the message, and does not queue it to be relayed to itself")]
        [Property("Finding", "S-87")]
        public async Task A_relaying_server_stores_mail_for_the_postmaster_at_its_own_name()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "postmaster@mx.hermod.test");
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "postmaster@mx.hermod.test", marker, "x"));

            Assert.Multiple(async () => {
                Assert.That(rcpts[0].Code,                                    Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Code,                                      Is.EqualTo(250),  Explain(client));
                Assert.That(await Server.Storage.WaitForMarkerAsync(marker),  Is.Not.Null,      "stored");
                Assert.That(Server.Queue.Queued.SelectMany(mail => mail.EnvelopeTo), Does.Not.Contain("postmaster@mx.hermod.test"), "not queued for relay");
            });

        }

    }

}
