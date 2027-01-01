using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 7208 §7.1: what a domain-spec may hold. macro-literal = %x21-24 / %x26-7E is every visible
    /// character but "%" - a "/" and a ":" too. The OpenSPF test suite has the case (a-colon-domain,
    /// mx-colon-domain: "domain-spec may contain any visible char except %").
    /// </summary>
    [TestFixture]
    public sealed class SpfDomainSpecTests
    {

        #region V-54: a "/" in the name an a or mx mechanism asks for

        private const String Domain        = "spec.test";
        private const String ClientAddress = "192.0.2.25";

        private static StubDnsClient Publish(String Record, String Name)

            => new StubDnsClient().
                   Answer(Domain,      DNSResourceRecordTypes.TXT, new TXT(DNSServiceName.Parse(Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1), Record)).
                   Answer(Name,        DNSResourceRecordTypes.A,   new A  (DomainName.Parse("host.spec.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.77"))).
                   Answer(Name,        DNSResourceRecordTypes.MX,  new MX (DomainName.Parse("host.spec.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), 10, DomainName.Parse("mx.spec.test"))).
                   Answer("mx.spec.test", DNSResourceRecordTypes.A, new A (DomainName.Parse("mx.spec.test"),   DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("192.0.2.77")));

        private static async Task<(SPFResult Result, String Queries)> CheckHost(StubDnsClient Dns, String Client)
        {

            var (result, _) = await new DNSVerifier(Dns, new CapturingLogger()).CheckSpfAsync(Domain, System.Net.IPAddress.Parse(Client));

            return (result, "queries: " + String.Join(", ", Dns.Queries.Select(query => $"{query.Name}/{query.Type}")));

        }


        [TestCase("v=spf1 a:foo:bar/baz.spec.test -all",       "foo:bar/baz.spec.test",  "192.0.2.77",   TestName = "A name with a slash in an SPF mechanism is a name: a:foo:bar/baz.spec.test")]
        [TestCase("v=spf1 mx:foo:bar/baz.spec.test -all",      "foo:bar/baz.spec.test",  "192.0.2.77",   TestName = "A name with a slash in an SPF mechanism is a name: mx:foo:bar/baz.spec.test")]
        [TestCase("v=spf1 a:0/26.2.0.192.spec.test/24 -all",   "0/26.2.0.192.spec.test", ClientAddress,  TestName = "A name with a slash in an SPF mechanism is a name: with a prefix length behind it")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-54")]
        [Description("RFC 7208 §5.3: a = \"a\" [ \":\" domain-spec ] [ dual-cidr-length ]; §7.1: domain-spec = macro-string domain-end, macro-literal = %x21-24 / %x26-7E - \"/\" is %x2F; a dual-cidr-length is \"/\" and digits at the end of the directive. A record that keeps to the syntax is evaluated, not a permerror")]
        public async Task A_name_with_a_slash_is_a_name(String Record, String Name, String Client)
        {

            var (result, queries) = await CheckHost(Publish(Record, Name), Client);

            Assert.That(result, Is.EqualTo(SPFResult.Pass), queries);

        }


        [TestCase("v=spf1 a:host.spec.test/24 -all",       SPFResult.Pass,       TestName = "A prefix length behind a name is one (a guard for V-54)")]
        [TestCase("v=spf1 a:host.spec.test/24//64 -all",   SPFResult.Pass,       TestName = "Two prefix lengths behind a name are them (a guard for V-54)")]
        [TestCase("v=spf1 a:host.spec.test/33 -all",       SPFResult.PermError,  TestName = "A prefix length of 33 is a permerror (a guard for V-54)")]
        [TestCase("v=spf1 a:host.spec.test/024 -all",      SPFResult.PermError,  TestName = "A prefix length with a leading zero is a permerror (a guard for V-54)")]
        [TestCase("v=spf1 a:host.spec.test/abc -all",      SPFResult.PermError,  TestName = "A name that ends in a slash and letters has no top label (a guard for V-54)")]
        [Property("Finding", "V-54")]
        [Description("RFC 7208 §5.6: ip4-cidr-length = \"/\" (\"0\" / %x31-39 0*1DIGIT), value range 0-32; §7.1: domain-end = ( \".\" toplabel [ \".\" ] ) / macro-expand, toplabel of letters, digits and \"-\"")]
        public async Task A_prefix_length_is_read_as_before(String Record, SPFResult Expected)
        {

            var (result, queries) = await CheckHost(Publish(Record, "host.spec.test"), ClientAddress);

            Assert.That(result, Is.EqualTo(Expected), queries);

        }

        #endregion

    }

}
