using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// How long the evaluation of an SPF record may take (RFC 7208 §4.6.4).
    /// </summary>
    [TestFixture]
    [Parallelizable(ParallelScope.Children)]
    public sealed class SpfTimeLimitTests
    {

        /// <summary>
        /// A record of "mx" mechanisms, each with ten MX hosts, none of them the client: eleven
        /// queries for each, all of them within the limits of §4.6.4.
        /// </summary>
        private static StubDnsClient Publish(String Domain, Int32 Mechanisms, String Last)
        {

            static DomainName Name(String Text) => DomainName.Parse(Text);

            var dns = new StubDnsClient { Delay = TimeSpan.FromSeconds(1) };

            dns.Answer(Domain, DNSResourceRecordTypes.TXT,
                       new TXT(DNSServiceName.Parse(Domain), DNSQueryClasses.IN, TimeSpan.FromHours(1),
                               $"v=spf1 {String.Join(" ", Enumerable.Range(0, Mechanisms).Select(i => $"mx:m{i}.{Domain}"))} {Last}"));

            for (var i = 0; i < Mechanisms; i++)
            {

                dns.Answer($"m{i}.{Domain}", DNSResourceRecordTypes.MX,
                           [ .. Enumerable.Range(0, 10).Select(j => new MX(Name($"m{i}.{Domain}"), DNSQueryClasses.IN, TimeSpan.FromHours(1), (UInt16) j, Name($"h{j}.m{i}.{Domain}"))) ]);

                for (var j = 0; j < 10; j++)
                    dns.Answer($"h{j}.m{i}.{Domain}", DNSResourceRecordTypes.A,
                               new A(Name($"h{j}.m{i}.{Domain}"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Parse("198.51.100.7")));

            }

            return dns;

        }

        private static async Task<(SPFResult? Result, TimeSpan Runtime)> CheckHost(StubDnsClient Dns, String Domain, TimeSpan AtMost)
        {

            using var stop  = new CancellationTokenSource();
            var       clock = Stopwatch.StartNew();
            var       check = new DNSVerifier(Dns, new CapturingLogger()).CheckSpfAsync(Domain, System.Net.IPAddress.Parse("192.0.2.25"), null, stop.Token);

            if (await Task.WhenAny(check, Task.Delay(AtMost)) != check)
            {
                stop.Cancel();
                try   { await check; }
                catch { }
                return (null, clock.Elapsed);
            }

            return ((await check).Result, clock.Elapsed);

        }


        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "V-63")]
        [Description("RFC 7208 §4.6.4: \"MTAs or other processors SHOULD impose a limit on the maximum amount of elapsed time to evaluate check_host(). Such a limit SHOULD allow at least 20 seconds. If such a limit is exceeded, the result of authorization SHOULD be \"temperror\"\" - ten \"mx\" of ten hosts each, every answer a second away: 111 seconds within every other limit")]
        public async Task The_evaluation_of_a_record_ends_in_time()
        {

            var (result, runtime) = await CheckHost(Publish("slow.test", 10, "-all"), "slow.test", TimeSpan.FromSeconds(30));

            Assert.That(result, Is.EqualTo(SPFResult.TempError), $"after {runtime.TotalSeconds:0} seconds");

        }


        [Test(Description = "RFC 7208 §4.6.4: \"Such a limit SHOULD allow at least 20 seconds\" - an evaluation of 12 seconds comes to its result (a guard)")]
        [Property("Finding", "V-63")]
        public async Task An_evaluation_of_twelve_seconds_comes_to_its_result()
        {

            var (result, runtime) = await CheckHost(Publish("patient.test", 1, "-all"), "patient.test", TimeSpan.FromSeconds(40));

            Assert.That(result, Is.EqualTo(SPFResult.Fail), $"after {runtime.TotalSeconds:0} seconds");

        }

    }

}
