using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// What becomes of a DMARC aggregate report when the DNS does not tell, for a moment, whether its
    /// destination consents.
    /// </summary>
    public sealed partial class DmarcReportTests
    {

        [TestCase(DNSResponseCodes.ServerFailure,  1, Category = Core.TestCategories.KnownIssue)]
        [TestCase(DNSResponseCodes.Refused,        1, Category = Core.TestCategories.KnownIssue)]
        [TestCase(DNSResponseCodes.NameError,      0)]
        [Property("Finding", "R-37")]
        [Description("RFC 9990 §4, step 5: \"If the result of this request is a temporary DNS error of some kind (e.g., a timeout), the Mail Receiver MAY elect to temporarily fail the delivery so the verification test can be repeated later\" - a MAY. Not done, an error of a second takes the report of a day, whose counts are kept nowhere else; RFC 9990 §3.5 speaks of an attempt that \"MUST be made to deliver an aggregate report to every remaining URI\"")]
        public async Task A_consent_that_could_not_be_looked_up_is_asked_for_again(DNSResponseCodes Error, Int32 Reports)
        {

            using var reporter = new Reporter();

            const String consent = "policy.test._report._dmarc.reports.example";
            reporter.Authorize("policy.test", "reports.example");
            reporter.Dns.Fail(consent, DNSResourceRecordTypes.TXT, Error);

            Assert.That(await reporter.Aggregate(Evaluation(Rua: "mailto:dmarc@reports.example")), Is.Empty, "nobody has consented yet");

            reporter.Dns.Recover(consent, DNSResourceRecordTypes.TXT);

            var queued = await reporter.Aggregate();

            Assert.That(queued, Has.Count.EqualTo(Reports), "the report, with the next ones");

            if (Reports > 0)
                Assert.That(Element(Xml(queued[0]), "record/row/count")?.Value, Is.EqualTo("1"), "and what it counted");

        }


        [Test]
        [Category(Core.TestCategories.KnownIssue)]
        [Property("Finding", "R-37")]
        [Description("RFC 9990 §3.5: \"An attempt MUST be made to deliver an aggregate report to every remaining URI\" - a queue that could not take the report, its disk full for a moment, was no attempt: the report goes with the next ones")]
        public async Task A_report_the_queue_could_not_take_is_sent_with_the_next_ones()
        {

            using var reporter = new Reporter();

            reporter.Queue.FailWhen = _ => true;
            Assert.That(await reporter.Aggregate(Evaluation()), Is.Empty);

            reporter.Queue.FailWhen = null;
            var queued = await reporter.Aggregate();

            Assert.That(queued, Has.Count.EqualTo(1));
            Assert.That(Element(Xml(queued[0]), "record/row/count")?.Value, Is.EqualTo("1"));

        }


        [Test]
        [Property("Finding", "R-37")]
        [Description("RFC 9990 §3.5, a guard for R-37: a report that was sent is not sent again - \"Long-term duplicate data is not ideal\"")]
        public async Task A_report_that_was_sent_is_not_sent_again()
        {

            using var reporter = new Reporter();

            await reporter.Aggregate(Evaluation());

            Assert.That(await reporter.Aggregate(), Has.Count.EqualTo(1));

        }

    }

}
