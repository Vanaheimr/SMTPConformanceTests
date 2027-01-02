using System.Net;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 8461 §3.3, §10.2: the policies a relay keeps - and how much of its memory the owner of a
    /// domain can fill with them.
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public sealed class MtaStsCacheTests
    {

        /// <summary>
        /// The policy host of every domain: a policy with as many lines nobody knows as fit into its size.
        /// </summary>
        private sealed class EveryPolicyHost(Int32 Octets) : HttpMessageHandler
        {

            public Int32 Requests;

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage Request, CancellationToken CancellationToken)
            {

                Interlocked.Increment(ref Requests);

                var policy = new StringBuilder("version: STSv1\r\nmode: enforce\r\nmx: mx.test\r\nmax_age: 31557600\r\n");
                for (var i = 0; policy.Length + 100 < Octets; i++)
                    policy.Append($"x{i}: ").Append('x', 80).Append("\r\n");

                var content = new ByteArrayContent(Encoding.ASCII.GetBytes(policy.ToString()));
                content.Headers.TryAddWithoutValidation("Content-Type", "text/plain");

                return Task.FromResult(new HttpResponseMessage(HttpStatusCode.OK) { Content = content, RequestMessage = Request });

            }

        }

        private static StubDnsClient EveryDomainHasAPolicy
            => new StubDnsClient().AnswerEvery("example", DNSResourceRecordTypes.TXT,
                                               name => [ new TXT(DomainName.ParseLenient(name), DNSQueryClasses.IN, TimeSpan.FromHours(1), "v=STSv1; id=1;") ]);


        [Test(Description = "RFC 8461 §3.2 lets a policy apply for a year, §3.3 lets it have 64 kilobytes, and no RFC says how many a sender keeps - but each mail to another name below one domain, a bounce say, has the relay keep one more, for a year: 1,000 mails took 145 MB")]
        [Property("Finding", "L-8")]
        [Category(TestCategories.KnownIssue)]
        public async Task The_policies_of_one_domain_do_not_fill_the_memory()
        {

            using var host     = new EveryPolicyHost(60_000);
            using var resolver = new MtaStsResolver(EveryDomainHasAPolicy, new CapturingLogger(), host);

            var before = GC.GetTotalMemory(forceFullCollection: true);

            for (var i = 0; i < 1_000; i++)
                await resolver.GetPolicyAsync($"n{i}.attacker.example");

            var grown = (GC.GetTotalMemory(forceFullCollection: true) - before) / 1_000_000;

            Assert.Multiple(() => {
                Assert.That(host.Requests,  Is.EqualTo(1_000),      "every policy was fetched");
                Assert.That(grown,          Is.LessThan(60),        "MB for 1,000 policies");
            });

            GC.KeepAlive(resolver);

        }


        [Test(Description = "RFC 8461 §3.3, a guard for L-8: \"if a valid (non-expired) policy exists in the sender's cache, the sender MUST apply that cached policy\" - also after many others; the policy of a domain is not pushed out by those of a stranger (§10.2)")]
        [Property("Finding", "L-8")]
        public async Task The_policy_of_a_domain_is_kept_beside_many_others()
        {

            using var host     = new EveryPolicyHost(100);
            using var large    = new EveryPolicyHost(60_000);
            using var resolver = new MtaStsResolver(EveryDomainHasAPolicy, new CapturingLogger(), new ByName(host, large));

            await resolver.GetPolicyAsync("friend.example");

            for (var i = 0; i < 1_000; i++)
                await resolver.GetPolicyAsync($"n{i}.attacker.example");

            var policy = await resolver.GetPolicyAsync("friend.example");

            Assert.Multiple(() => {
                Assert.That(policy.Mode,    Is.EqualTo(MtaStsMode.Enforce));
                Assert.That(host.Requests,  Is.EqualTo(1), "fetched once, and kept");
            });

        }

        private sealed class ByName(HttpMessageHandler Friend, HttpMessageHandler Others) : HttpMessageHandler
        {

            private readonly HttpMessageInvoker friend = new(Friend);
            private readonly HttpMessageInvoker others = new(Others);

            protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage Request, CancellationToken CancellationToken)
                => (Request.RequestUri!.Host == "mta-sts.friend.example" ? friend : others).SendAsync(Request, CancellationToken);

        }

    }

}
