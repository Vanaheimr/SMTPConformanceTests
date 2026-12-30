using System.Net;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §4.4: the name the reverse DNS gives the client's address, in the TCP-info of the
    /// Received line. TCP-info = address-literal / ( Domain FWS address-literal ) - a Domain, or
    /// nothing but the address. A PTR record is the client's to write: the owner of an address
    /// writes the record of its reverse name, and a DNS label may hold any octet (RFC 2181 §11).
    /// The clients connect from addresses of the loopback network, each with a PTR record of its own.
    /// </summary>
    [TestFixture]
    public sealed partial class ReceivedReverseNameTests : HermodServerTestBase
    {

        private static readonly (String Client, String Name)[] ReverseNames = [
            ("127.0.0.21", "mail\r\nX-Injected: yes.client.example"),
            ("127.0.0.22", "mail client.example"),
            ("127.0.0.23", "mail).client.example"),
            ("127.0.0.24", "mail_1.client.example"),
            ("127.0.0.25", "mail\n.client.example"),
            ("127.0.0.31", "mail.client.example"),
            ("127.0.0.32", "mail-1.sub.client.example")
        ];

        private static StubDnsClient Reverse()
        {

            var dns = new StubDnsClient();

            foreach (var (client, name) in ReverseNames)
            {
                var owner = String.Join('.', IPAddress.Parse(client).GetAddressBytes().Reverse()) + ".in-addr.arpa";
                dns.Answer(owner, DNSResourceRecordTypes.PTR,
                           new PTR(DNSServiceName.Parse(owner), DNSQueryClasses.IN, TimeSpan.FromHours(1), DNSServiceName.Parse(name)));
            }

            return dns;

        }

        protected override HermodSmtpServerFixtureOptions Options
            => new() { Dns = Reverse() };


        /// <summary>
        /// The header section of a stored message, its fields unfolded, in order.
        /// </summary>
        private static IReadOnlyList<String> Fields(String Raw)
        {

            var end    = Raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var header = end >= 0 ? Raw[..(end + 2)] : Raw;

            return [.. Regex.Split(header, "\r\n(?![ \t])").Where(field => field.Length > 0).Select(field => Regex.Replace(field, "\r\n[ \t]+", " "))];

        }

        // RFC 5321 §4.1.2: Domain = sub-domain *("." sub-domain), sub-domain = Let-dig [Ldh-str].
        private const String Domain         = @"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*";
        private const String AddressLiteral = @"\[[^\[\]\s]+\]";

        // RFC 5321 §4.4: From-domain = "FROM" FWS Extended-Domain; Extended-Domain = Domain /
        // ( Domain FWS "(" TCP-info ")" ) / ( address-literal FWS "(" TCP-info ")" ); TCP-info =
        // address-literal / ( Domain FWS address-literal ) - and then By-domain = CFWS "BY" ...
        [GeneratedRegex(@"^Received:\s+from\s+(?:" + Domain + "|" + AddressLiteral + @")\s+\((?:(?<name>" + Domain + @")\s+)?(?<literal>" + AddressLiteral + @")\)\s+by\s", RegexOptions.IgnoreCase)]
        private static partial Regex FromDomain();


        /// <summary>
        /// One message to alice from the given client address; the header fields of what was stored.
        /// </summary>
        private async Task<(IReadOnlyList<String>? Fields, String Explanation)> ReceiveFrom(String Client)
        {

            await using var client = await Server.ConnectAndEhloAsync(From: IPAddress.Parse(Client));
            var marker = Marker();

            await client.SendMailAsync("sender@client.example", "alice@hermod.test",
                                       RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            return (stored is null ? null : Fields(stored.Raw), Explain(client));

        }


        #region S-70: a reverse name that is no Domain

        public static IEnumerable<TestCaseData> ReverseNamesThatAreNoDomain()
        {

            static TestCaseData Case(String Client, String What)
                => new TestCaseData(Client).SetName($"The Received line takes no reverse name that is no Domain: {What}")
                                           .SetProperty("Finding", "S-70");

            yield return Case("127.0.0.21", "CR LF and a header field");
            yield return Case("127.0.0.22", "a space");
            yield return Case("127.0.0.23", "a parenthesis");
            yield return Case("127.0.0.24", "an underscore");
            yield return Case("127.0.0.25", "a bare LF");

        }


        [TestCaseSource(nameof(ReverseNamesThatAreNoDomain))]
        [Description("RFC 5321 §4.4: TCP-info = address-literal / ( Domain FWS address-literal ), \"Information derived by server from TCP connection\" - a name the reverse DNS gives the client's address that is no Domain is not put into the Received line, which has the address alone; RFC 5322 §2.2: a header field is a name, a colon and a body - a CR LF in the name makes no field of its own")]
        public async Task The_Received_line_takes_no_reverse_name_that_is_no_Domain(String Client)
        {

            var (fields, explanation) = await ReceiveFrom(Client);

            Assert.That(fields, Is.Not.Null, explanation);

            var received = fields!.First(field => field.StartsWith("Received:", StringComparison.OrdinalIgnoreCase));
            var match    = FromDomain().Match(received);

            Assert.Multiple(() => {
                Assert.That(fields,                        Has.None.StartsWith("X-Injected"),    "a header field the reverse name made");
                Assert.That(received,                      Does.Not.Contain("\n").And.Not.Contain("\r"), "a line break in the Received field");
                Assert.That(match.Success,                 Is.True,                              "From-domain = \"FROM\" FWS Extended-Domain, TCP-info, then BY: " + received);
                Assert.That(match.Groups["literal"].Value, Is.EqualTo($"[{Client}]"),           "TCP-info: " + received);
            });

        }


        [TestCase("127.0.0.31", "mail.client.example",        TestName = "The Received line names the client by its reverse name (a guard for S-70)")]
        [TestCase("127.0.0.32", "mail-1.sub.client.example",  TestName = "The Received line names the client by a reverse name with a hyphen (a guard for S-70)")]
        [Description("RFC 5321 §4.4: TCP-info = Domain FWS address-literal - a reverse name that is a Domain is in the Received line with the address")]
        [Property("Finding", "S-70")]
        public async Task The_Received_line_names_the_client_by_its_reverse_name(String Client, String Name)
        {

            var (fields, explanation) = await ReceiveFrom(Client);

            Assert.That(fields, Is.Not.Null, explanation);

            var received = fields!.First(field => field.StartsWith("Received:", StringComparison.OrdinalIgnoreCase));
            var match    = FromDomain().Match(received);

            Assert.Multiple(() => {
                Assert.That(match.Success,                 Is.True,                     received);
                Assert.That(match.Groups["name"].Value,    Is.EqualTo(Name),            received);
                Assert.That(match.Groups["literal"].Value, Is.EqualTo($"[{Client}]"),  received);
            });

        }

        #endregion

    }

}
