using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// A policy that is delegated as RFC 8461 §8.2 describes it: "_mta-sts" below the Policy Domain
    /// is an alias of "_mta-sts" below the provider. Asked for with the DNS client the relay has,
    /// not with a stub of it (M-13).
    /// </summary>
    [TestFixture]
    public sealed class MtaStsDelegationTests
    {

        private const String Domain = "user.test";

        [TestCase("_mta-sts.provider.test", true,  Category = TestCategories.KnownIssue, TestName = "A delegated MTA-STS policy: _mta-sts of the provider, CNAME and TXT in one answer")]
        [TestCase("_mta-sts.provider.test", false, Category = TestCategories.KnownIssue, TestName = "A delegated MTA-STS policy: _mta-sts of the provider, the CNAME alone")]
        [TestCase("mta-sts.provider.test",  true,                                        TestName = "A delegated MTA-STS policy: a host name of the provider")]
        [TestCase(null,                     true,                                        TestName = "An MTA-STS policy that is not delegated")]
        [Property("Finding", "M-13")]
        [Description("RFC 8461 §3.1: \"The \"_mta-sts\" record MAY return a CNAME that points (directly or via other CNAMEs) to a TXT record, in which case senders MUST follow the CNAME pointers\"; §8.2 has the \"_mta-sts\" of a provider as its example")]
        public async Task A_delegated_policy_is_followed(String? Target, Boolean FollowsAliases)
        {

            using var dns = new ScriptedDnsServer { FollowsAliases = FollowsAliases };

            if (Target is not null)
                dns.Alias($"_mta-sts.{Domain}", Target);

            dns.Text(Target ?? $"_mta-sts.{Domain}", "v=STSv1; id=20270101;");

            using var resolver = new MtaStsResolver(new DNSClient(IPv4Address.Parse("127.0.0.1"), IPPort.Parse(dns.Port), TimeSpan.FromSeconds(3)),
                                                    new CapturingLogger(),
                                                    new MtaStsPolicyHost(Domain));

            var policy = await resolver.GetPolicyAsync(Domain);

            Assert.That(dns.Queries, Has.Member($"_mta-sts.{Domain}"),  "the policy is asked for");
            Assert.That(policy.Mode, Is.EqualTo(MtaStsMode.Enforce),    $"asked for: {String.Join(", ", dns.Queries)}");

        }

    }

}
