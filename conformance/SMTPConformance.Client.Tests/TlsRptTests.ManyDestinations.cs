using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// How many mails a TLSRPT record can have this server send to people who never asked for one.
    /// </summary>
    public sealed partial class TlsRptTests
    {

        [TestCase(  2)]
        [TestCase(500, Category = TestCategories.KnownIssue)]
        [Property("Finding", "T-28")]
        [Description("RFC 8460 §3 lets a domain name several URIs, and sets no limit; nor does it ask the destination, as RFC 9990 §4 does for DMARC because otherwise \"the victim will in turn be flooded with unwanted reports\". Whoever owns a domain with a wildcard record gets one mail from this server to each address he lists, for each name below the domain: no requirement, but an amplifier without a limit")]
        public async Task A_record_with_many_addresses_gets_a_limited_number_of_reports(Int32 Addresses)
        {

            using var reporter = new Reporter().Publish("policy.test", "v=TLSRPTv1; rua=" + String.Join(',', Enumerable.Range(1, Addresses).Select(i => $"mailto:victim{i}@elsewhere{i % 50}.example")));

            var queued = await reporter.Report();

            Assert.That(queued.Count, Is.InRange(Math.Min(Addresses, 2), 20));

        }


        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "T-29")]
        [Description("RFC 8460 §5.5: \"a sender SHOULD attempt redelivery for up to 24 hours after the initial attempt\" - a report the queue could not take, its disk full for a moment, never had an initial attempt, and its counts are kept nowhere else: it goes with the next ones")]
        public async Task A_report_the_queue_could_not_take_is_sent_with_the_next_ones()
        {

            using var reporter = new Reporter().Publish("policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test");

            reporter.Queue.FailWhen = _ => true;
            Assert.That(await reporter.Report(), Is.Empty);

            reporter.Queue.FailWhen = null;
            await reporter.Service.GenerateAndSendAsync(CancellationToken.None);

            Assert.That(reporter.Queue.Queued, Has.Count.EqualTo(1));

            var summary = Json(reporter.Queue.Queued.Single()).GetProperty("policies")[0].GetProperty("summary");

            Assert.Multiple(() => {
                Assert.That(summary.GetProperty("total-successful-session-count").GetInt32(),  Is.EqualTo(2));
                Assert.That(summary.GetProperty("total-failure-session-count").GetInt32(),     Is.EqualTo(1));
            });

        }

    }

}
