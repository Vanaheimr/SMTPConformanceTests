using NUnit.Framework;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// S-86: a domain literal of the server's own address. RFC 1123 §5.2.17: "An SMTP MUST accept
    /// and recognize a domain literal for any of its own IP addresses". RFC 5321 replaced the mail
    /// transport text of RFC 1123 without repeating the sentence, and kept the literal for what it
    /// is for (§4.1.3): "Sometimes a host is not known to the domain name system and communication
    /// (and, in particular, communication to report and repair the error) is blocked. To bypass
    /// this barrier, a special literal form of the address is allowed as an alternative to a domain
    /// name." Postfix delivers mail for user@[the.net.work.address] of its own interfaces locally
    /// (postconf(5), mydestination). The client of these tests connects to 127.0.0.1.
    /// </summary>
    [TestFixture]
    public sealed class OwnAddressLiteralTests : HermodServerTestBase
    {

        private static IEnumerable<TestCaseData> OwnLiterals()
        {

            TestCaseData Case(String Recipient, String Why)
                => new TestCaseData(Recipient).SetName($"{Recipient} ({Why})")
                                              .SetProperty("Finding", "S-86");

            yield return Case("postmaster@[127.0.0.1]",  "the postmaster, at the address the client is connected to");
            yield return Case("alice@[127.0.0.1]",       "a mailbox, at the address the client is connected to");

        }

        private static IEnumerable<TestCaseData> OtherLiterals()
        {

            TestCaseData Case(String Recipient, String Why)
                => new TestCaseData(Recipient).SetName($"{Recipient} ({Why})")
                                              .SetProperty("Finding", "S-86");

            yield return Case("postmaster@[192.0.2.1]",         "the postmaster of another host");
            yield return Case("alice@[IPv6:2001:db8::1]",        "a mailbox of another host");

        }


        [TestCaseSource(nameof(OwnLiterals))]
        [Description("RFC 1123 §5.2.17: \"An SMTP MUST accept and recognize a domain literal for any of its own IP addresses\"; RFC 5321 §4.1.3: the literal is \"an alternative to a domain name\" where DNS blocks \"communication to report and repair the error\" - a recipient at the server's own address is the server's own: taken without authentication, and stored, not relayed")]
        public async Task A_domain_literal_of_the_servers_own_address_is_its_own(String Recipient)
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


        [TestCaseSource(nameof(OtherLiterals))]
        [Description("RFC 5321 §3.6.1, §7.1: a domain literal of another host is no local domain - to a client that is not signed in, a relay, and refused")]
        public async Task A_domain_literal_of_another_host_is_relayed_and_refused_without_authentication(String Recipient)
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", Recipient);

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Code,          Is.EqualTo(550),      Explain(client));
                Assert.That(rcpts[0].EnhancedCode,  Is.EqualTo("5.7.1"),  Explain(client));
            });

        }

    }


    /// <summary>
    /// S-86 for a server that relays for every client: a message to its own address literal is
    /// stored, not queued to be sent - to itself, where it would be relayed again.
    /// </summary>
    [TestFixture]
    public sealed class OwnAddressLiteralRelayTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { RequireAuthForRelay = false };


        [Test(Description = "RFC 1123 §5.2.17: \"An SMTP MUST accept and recognize a domain literal for any of its own IP addresses\" - recognized, a recipient at the server's own address is not relayed: the queue would send it to the server itself, which would relay it again, until the Received fields end the loop (RFC 5321 §6.3)")]
        [Property("Finding", "S-86")]
        public async Task A_relaying_server_stores_mail_for_its_own_address_literal()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "bob@[127.0.0.1]");
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "bob@[127.0.0.1]", marker, "x"));

            Assert.Multiple(async () => {
                Assert.That(rcpts[0].Code,                                    Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Code,                                      Is.EqualTo(250),  Explain(client));
                Assert.That(await Server.Storage.WaitForMarkerAsync(marker),  Is.Not.Null,      "stored");
                Assert.That(Server.Queue.Queued.SelectMany(mail => mail.EnvelopeTo), Does.Not.Contain("bob@[127.0.0.1]"), "not queued for relay");
            });

        }


        [Test(Description = "RFC 5321 §4.1.3: a domain literal of another host is relayed by a server that relays - queued, not stored (a guard for S-86)")]
        [Property("Finding", "S-86")]
        public async Task A_relaying_server_queues_mail_for_another_hosts_address_literal()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "bob@[192.0.2.1]");
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "bob@[192.0.2.1]", marker, "x"));

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Code,                                            Is.EqualTo(250),                 Explain(client));
                Assert.That(final?.Code,                                              Is.EqualTo(250),                 Explain(client));
                Assert.That(Server.Queue.Queued.SelectMany(mail => mail.EnvelopeTo),  Does.Contain("bob@[192.0.2.1]"), "queued for relay");
                Assert.That(Server.Storage.CountWithMarker(marker),                   Is.Zero,                         "not stored");
            });

        }

    }

}
