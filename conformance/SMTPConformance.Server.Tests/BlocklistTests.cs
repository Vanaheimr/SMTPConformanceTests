using IPAddress = System.Net.IPAddress;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The DNS blocklist (RFC 5782) of the tests: its entries, as its zone would hold them.
    /// </summary>
    internal static class Blocklist
    {

        /// <summary>
        /// The client the lists of the tests name. Not 127.0.0.1: RFC 5782 §5, "IPv4-based DNSxLs
        /// MUST NOT contain an entry for 127.0.0.1" - a list that names it names every address.
        /// </summary>
        public static readonly IPAddress Listed = IPAddress.Parse("127.0.0.9");

        /// <summary>
        /// The name a list is asked about an IPv4 address by: its octets reversed, then the list
        /// (RFC 5782 §2.1).
        /// </summary>
        public static String NameOf(IPAddress Client, String Zone)
            => String.Join('.', Client.GetAddressBytes().Reverse()) + "." + Zone;

        public static A Entry(String Name, String Answer)
            => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), IPv4Address.Parse(Answer));

        /// <summary>
        /// Enter a client into the list, with the A records it answers for it.
        /// </summary>
        public static StubDnsClient Lists(this StubDnsClient Dns, String Zone, String Client, params String[] Answers)
        {
            var name = NameOf(IPAddress.Parse(Client), Zone);
            return Dns.Answer(name, DNSResourceRecordTypes.A, [ .. Answers.Select(answer => Entry(name, answer)) ]);
        }

        /// <summary>
        /// The configuration of a server that refuses the clients the list names - and asks about
        /// loopback addresses, so that a list can be heard at all.
        /// </summary>
        public static DnsBlocklistConfig RejectingBy(String Zone)
            => new () {
                   Zones                  = [ Zone ],
                   Action                 = DnsBlocklistAction.Reject,
                   CheckPrivateAddresses  = true
               };

    }


    /// <summary>
    /// RFC 5782: DNS blocklists asked about the client - the name of the question, what an
    /// answer means, and RFC 5321 §4.5.1's postmaster, who stays reachable for a listed client.
    /// </summary>
    /// <remarks>
    /// The list is one as RFC 5782 has it: it names its test address 127.0.0.2 and not 127.0.0.1
    /// (§5). The tests' clients connect from other addresses of the loopback network - 127.0.0.9,
    /// which the list names, and more - and the server is told to ask about private addresses.
    /// </remarks>
    [TestFixture]
    public sealed class BlocklistTests : HermodServerTestBase
    {

        private const String Zone = "bl.test";

        // A container without IPv6 - as the CI's Debian one may be - listens on IPv4 alone.
        private static readonly Boolean ipv6 = IPv6LoopbackUsable();

        private static Boolean IPv6LoopbackUsable()
        {
            try
            {
                using var socket = new System.Net.Sockets.Socket(System.Net.Sockets.AddressFamily.InterNetworkV6, System.Net.Sockets.SocketType.Stream, System.Net.Sockets.ProtocolType.Tcp);
                socket.Bind(new System.Net.IPEndPoint(IPAddress.IPv6Loopback, 0));
                return true;
            }
            catch (System.Net.Sockets.SocketException)
            {
                return false;
            }
        }

        protected override HermodSmtpServerFixtureOptions Options
            => new() {
                   ListenAddresses  = ipv6 ? [ IPAddress.Any, IPAddress.IPv6Any ] : [ IPAddress.Any ],
                   DnsBlocklists    = Blocklist.RejectingBy(Zone),
                   Dns              = new StubDnsClient().
                                          Lists(Zone, "127.0.0.2",  "127.0.0.2").                    // the test entry (RFC 5782 §5)
                                          Lists(Zone, "127.0.0.9",  "127.0.0.2").                    // the convention (§2.1)
                                          Lists(Zone, "127.0.0.10", "127.0.0.10").                   // a value of its own (§2.3)
                                          Lists(Zone, "127.0.0.11", "127.0.0.6").                    // a bit mask: 2 | 4 (§2.3)
                                          Lists(Zone, "127.0.0.12", "127.0.1.1", "127.0.1.2").       // two sublists (§2.3)
                                          Lists(Zone, "127.0.0.20", "192.0.2.1").                    // outside 127.0.0.0/8
                                          Lists(Zone, "127.0.0.21", "127.255.255.254").              // what Spamhaus says to a public resolver
                                          Answer(Blocklist.NameOf(IPAddress.Parse("127.0.0.30"), Zone), DNSResourceRecordTypes.TXT,
                                                 new TXT(DomainName.Parse(Blocklist.NameOf(IPAddress.Parse("127.0.0.30"), Zone)), DNSQueryClasses.IN, TimeSpan.FromMinutes(5), "A reason, and no A record"))
               };

        /// <summary>
        /// Connect to the MTA port over the IPv6 loopback, EHLO.
        /// </summary>
        private async Task<RawSmtpClient> ConnectOverIPv6Async()
        {

            var endPoint = Server.Server.MtaEndPoints.First(endPoint => endPoint.AddressFamily == System.Net.Sockets.AddressFamily.InterNetworkV6);

            var (client, _) = await RawSmtpClient.ConnectAndGreetAsync("::1", (UInt16) endPoint.Port);
            await client.EhloAsync("client.example");

            return client;

        }

        private IReadOnlyList<String> AskedAbout
            => [ .. Server.Dns.Queries.ToArray().
                               Where (query => query.Type == DNSResourceRecordTypes.A && query.Name.EndsWith("." + Zone)).
                               Select(query => query.Name) ];


        [Test(Description = "RFC 5782 §2.1: the question is the client's IPv4 address with its octets reversed, followed by the list's domain")]
        public async Task An_IPv4_client_is_asked_about_by_its_reversed_octets()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: Blocklist.Listed);
            await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.That(AskedAbout, Does.Contain("9.0.0.127." + Zone), Explain(client));

        }


        [Test(Description = "RFC 5782 §2.1: a client the list names (an A record, conventionally 127.0.0.2) is refused - permanently, at RCPT, and saying why (RFC 3463 §3.8, 5.7.1)")]
        public async Task A_listed_client_is_refused_its_recipients()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: Blocklist.Listed);
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Class,         Is.EqualTo(5),                      Explain(client));
                Assert.That(rcpts[0].EnhancedCode,  Is.EqualTo("5.7.1"),                Explain(client));
                Assert.That(rcpts[0].Text,          Does.Contain(Zone),                 "the reply names the list");
            });

        }


        public static IEnumerable<TestCaseData> AnyARecord()
        {

            TestCaseData Case(String Client, String Answer)
                => new TestCaseData(Client).SetName($"Any A record lists the client: {Answer}");

            TestCaseData Finding(String Client, String Answer)
                => Case(Client, Answer).SetProperty("Finding", "S-60");

            yield return Case   ("127.0.0.10", "127.0.0.10, a value of the list's own");
            yield return Case   ("127.0.0.11", "127.0.0.6, a bit mask");
            yield return Case   ("127.0.0.12", "127.0.1.1 and 127.0.1.2, two sublists");
            yield return Finding("127.0.0.20", "192.0.2.1, outside 127.0.0.0/8");
            yield return Finding("127.0.0.21", "127.255.255.254, in 127.255.255.0/24");

        }

        [TestCaseSource(nameof(AnyARecord))]
        [Description("RFC 5782 §6: \"A client MUST interpret any returned A record as meaning that an address or domain is listed in a DNSxL\" - whatever its value; the list's test entries (§5) are as they must be, so the answer is the list's")]
        public async Task Any_A_record_lists_the_client(String Client)
        {

            await using var client = await Server.ConnectAndEhloAsync(From: IPAddress.Parse(Client));
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.That(rcpts[0].Class, Is.EqualTo(5), Explain(client));

        }


        [Test(Description = "RFC 5782 §2.1: \"Client software MUST check the A record and MAY check the TXT record\"; §6: it is any returned A record that means an address is listed - a TXT record without one names nobody")]
        public async Task A_TXT_record_alone_does_not_list_the_client()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: IPAddress.Parse("127.0.0.30"));
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.That(rcpts[0].Code, Is.EqualTo(250), Explain(client));

        }


        [Test(Description = "RFC 5782 §2.1: \"if an IP address is not listed in the DNSxL, there MUST NOT be any records for the address\" - a client the list has no record for, 127.0.0.1 (§5), is served")]
        public async Task An_IPv4_client_the_list_does_not_name_is_served()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: IPAddress.Loopback);
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.That(rcpts[0].Code, Is.EqualTo(250), Explain(client));

        }


        [Test(Description = "RFC 5321 §4.5.1: \"SMTP systems are expected to make every reasonable effort to accept mail directed to Postmaster from any other system\" - also from one a blocklist names")]
        public async Task A_listed_client_still_reaches_the_postmaster()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: Blocklist.Listed);

            var marker = Marker();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "postmaster@hermod.test", "Postmaster");
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "postmaster@hermod.test", marker, "Why am I listed?"));

            Assert.Multiple(async () => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code),                   Is.EqualTo(new[] { 250, 250 }),  Explain(client));
                Assert.That(final?.Code,                                         Is.EqualTo(250),                 Explain(client));
                Assert.That(await Server.Storage.WaitForMarkerAsync(marker),     Is.Not.Null,                     "stored");
            });

        }


        [Test(Description = "RFC 5321 §4.1.2: \"For any purposes that require generating or comparing Local-parts (e.g., to specific mailbox names), all quoted forms MUST be treated as equivalent\"; §4.5.1: \"SMTP systems are expected to make every reasonable effort to accept mail directed to Postmaster from any other system\" - the postmaster in quotes too, from a client a blocklist names")]
        [Property("Finding", "S-85")]
        public async Task A_listed_client_still_reaches_the_postmaster_in_a_quoted_form()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: Blocklist.Listed);

            var marker     = Marker();
            var recipients = RecipientValidationTests.QuotedPostmasters().Select(data => (String) data.Arguments[0]!).ToArray();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", recipients);
            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "postmaster@hermod.test", marker, "Why am I listed?"));

            Assert.Multiple(async () => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code).ToArray(),      Is.EqualTo(recipients.Select(_ => 250).ToArray()),  Explain(client));
                Assert.That(final?.Code,                                     Is.EqualTo(250),                                    Explain(client));
                Assert.That(await Server.Storage.WaitForMarkerAsync(marker),  Is.Not.Null,                                        "stored");
            });

        }


        [Test(Description = "RFC 5782 §2.4: an IPv6 client is asked about by \"a 32-component hex nibble-reversed IPv6 address suffixed by the DNSxL domain\"; one the list does not name is served")]
        public async Task An_IPv6_client_is_asked_about_by_its_reversed_nibbles()
        {

            Assume.That(ipv6, "no IPv6 loopback on this host");

            await using var client = await ConnectOverIPv6Async();
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.Multiple(() => {
                Assert.That(AskedAbout,       Does.Contain(String.Concat(Enumerable.Repeat("0.", 31)).Insert(0, "1.") + Zone), Explain(client));
                Assert.That(rcpts[0].Code,    Is.EqualTo(250),                                                                 Explain(client));
            });

        }

    }


    /// <summary>
    /// RFC 5782 §5: "The combination of a test address that MUST exist and an address that MUST
    /// NOT exist allows a client system to check that a domain still contains DNSxL data, and to
    /// defend against DNSxLs that deliberately or by accident install a wildcard that returns an A
    /// record for all queries. DNSxL clients SHOULD periodically check appropriate test entries to
    /// ensure that the DNSxLs they are using are still operating." A list that names 127.0.0.1
    /// names everybody: it says nothing of the client.
    /// </summary>
    [TestFixture]
    public sealed class BlocklistNamingEverybodyTests : HermodServerTestBase
    {

        private const String Zone = "everybody.test";

        protected override HermodSmtpServerFixtureOptions Options
            => new() {
                   DnsBlocklists  = Blocklist.RejectingBy(Zone),
                   Dns            = new StubDnsClient().AnswerEvery(Zone, DNSResourceRecordTypes.A, name => [ Blocklist.Entry(name, "127.0.0.2") ])
               };


        [Test(Description = "RFC 5782 §5: \"DNSxL clients SHOULD periodically check appropriate test entries to ensure that the DNSxLs they are using are still operating\" - a list that answers 127.0.0.2 for 127.0.0.1, which it \"MUST NOT contain\", answers so for every address: a wildcard, and no reason to refuse a client")]
        [Property("Finding", "S-61")]
        public async Task A_list_that_names_127_0_0_1_refuses_nobody()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: Blocklist.Listed);
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.That(rcpts[0].Code, Is.EqualTo(250), Explain(client));

        }

    }


    /// <summary>
    /// RFC 5782 §5: the test entries defend against a list that "by accident install[s] a wildcard
    /// that returns an A record for all queries" - as the domain of a list that was given up does,
    /// once someone parks it: every name has the address of the parking page.
    /// </summary>
    [TestFixture]
    public sealed class BlocklistOfAParkedDomainTests : HermodServerTestBase
    {

        private const String Zone = "parked.test";

        protected override HermodSmtpServerFixtureOptions Options
            => new() {
                   DnsBlocklists  = Blocklist.RejectingBy(Zone),
                   Dns            = new StubDnsClient().AnswerEvery(Zone, DNSResourceRecordTypes.A, name => [ Blocklist.Entry(name, "192.0.2.80") ])
               };


        [Test(Description = "RFC 5782 §5: a domain that answers every name - 127.0.0.1, which a list \"MUST NOT contain\", too - is no list that still operates: it refuses nobody (a guard for S-60 and S-61)")]
        public async Task A_parked_domain_refuses_nobody()
        {

            await using var client = await Server.ConnectAndEhloAsync(From: Blocklist.Listed);
            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            Assert.That(rcpts[0].Code, Is.EqualTo(250), Explain(client));

        }

    }

}
