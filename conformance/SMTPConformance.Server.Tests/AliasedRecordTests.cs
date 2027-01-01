using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

using IPAddress = System.Net.IPAddress;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The records of DKIM and DMARC behind an alias, asked for with the DNS client the stack has -
    /// not with a stub of it. A domain that has its mail sent by somebody else points its
    /// "_domainkey" and "_dmarc" names at names of that somebody, which begin with an underscore
    /// as well (V-61).
    /// </summary>
    [TestFixture]
    public sealed class AliasedRecordTests
    {

        private const String Author = "author.test";

        private static async Task<DnsVerificationResult> Verify(ScriptedDnsServer Dns, String SignedMessage)
        {

            var client = new DNSClient(IPv4Address.Parse("127.0.0.1"),
                                       IPPort.Parse(Dns.Port),
                                       TimeSpan.FromSeconds(3));

            return await new DNSVerifier(client, new CapturingLogger()).
                             VerifyAsync(Author, IPAddress.Parse("192.0.2.25"), $"news@{Author}", $"mx.{Author}", EMailMessage.Parse(SignedMessage));

        }

        private static String Message()

            => $"From: <news@{Author}>\r\n" +
               "To: <alice@hermod.test>\r\n" +
               "Subject: Records behind an alias\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@{Author}>\r\n" +
               "Date: Fri, 01 Jan 2027 10:00:00 +0000\r\n" +
               "\r\n" +
               "Hello.\r\n";


        [TestCase("test-author._domainkey.provider.test", true,  Category = TestCategories.KnownIssue, TestName = "A DKIM key behind an alias to a name with an underscore: CNAME and TXT in one answer")]
        [TestCase("test-author._domainkey.provider.test", false, Category = TestCategories.KnownIssue, TestName = "A DKIM key behind an alias to a name with an underscore: the CNAME alone")]
        [TestCase("test.dkim.provider.test",              true,                                        TestName = "A DKIM key behind an alias to a host name: CNAME and TXT in one answer")]
        [TestCase("test.dkim.provider.test",              false,                                       TestName = "A DKIM key behind an alias to a host name: the CNAME alone")]
        [TestCase(null,                                   true,                                        TestName = "A DKIM key behind no alias")]
        [Property("Finding", "V-61")]
        [Description("RFC 1034 §3.6.2: a name server that finds a CNAME \"includes the CNAME record in the response and restarts the query at the domain name specified in the data field of the CNAME record\"; RFC 2181 §11: \"any binary string whatever can be used as the label of any resource record\" - the \"_domainkey\" of the provider too")]
        public async Task A_DKIM_key_behind_an_alias_verifies(String? Target, Boolean FollowsAliases)
        {

            using var key = new TestDkimKey(Author);
            using var dns = new ScriptedDnsServer { FollowsAliases = FollowsAliases };

            if (Target is not null)
                dns.Alias(key.RecordName, Target);

            dns.Text(Target ?? key.RecordName, key.Record().Text);

            var result = await Verify(dns, key.Sign(Message()));

            Assert.That(dns.Queries, Has.Member(key.RecordName), "the key is asked for");
            Assert.That(result.Dkim, Is.EqualTo(DkimResult.Pass), $"{result.DkimDetails}; asked for: {String.Join(", ", dns.Queries)}");

        }


        [TestCase("_dmarc.provider.test", true,  Category = TestCategories.KnownIssue, TestName = "A DMARC policy behind an alias to a name with an underscore: CNAME and TXT in one answer")]
        [TestCase("_dmarc.provider.test", false, Category = TestCategories.KnownIssue, TestName = "A DMARC policy behind an alias to a name with an underscore: the CNAME alone")]
        [TestCase("dmarc.provider.test",  true,                                        TestName = "A DMARC policy behind an alias to a host name: CNAME and TXT in one answer")]
        [TestCase(null,                   true,                                        TestName = "A DMARC policy behind no alias")]
        [Property("Finding", "V-61")]
        [Description("RFC 1034 §3.6.2, RFC 2181 §11 (as above), RFC 9989 §4.10.1: the policy of the author domain is the TXT record at \"_dmarc\" below it - p=reject refuses a message that is not signed, wherever the owner of the domain keeps the record")]
        public async Task A_DMARC_policy_behind_an_alias_is_the_policy(String? Target, Boolean FollowsAliases)
        {

            using var dns = new ScriptedDnsServer { FollowsAliases = FollowsAliases };

            if (Target is not null)
                dns.Alias($"_dmarc.{Author}", Target);

            dns.Text(Target ?? $"_dmarc.{Author}", "v=DMARC1; p=reject");

            var result = await Verify(dns, Message());

            Assert.That(dns.Queries, Has.Member($"_dmarc.{Author}"), "the policy is asked for");

            Assert.Multiple(() => {
                Assert.That(result.Dmarc,       Is.EqualTo(DmarcResult.Fail), $"asked for: {String.Join(", ", dns.Queries)}");
                Assert.That(result.DmarcPolicy, Is.EqualTo("reject"));
            });

        }

    }

}
