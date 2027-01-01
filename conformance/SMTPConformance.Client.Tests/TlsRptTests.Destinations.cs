using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class TlsRptTests
    {

        #region T-20: a report address with an internationalized domain

        [TestCase("RCPT TO", "b%C3%BCcher.test",   Category = TestCategories.KnownIssue)]
        [TestCase("To",      "b%C3%BCcher.test",   Category = TestCategories.KnownIssue)]
        [TestCase("RCPT TO", "xn--bcher-kva.test")]
        [TestCase("To",      "xn--bcher-kva.test")]
        [Description("RFC 8460 §3: \"In the case of \"mailto\", reports should be submitted to the specified email address [RFC6068]\"; RFC 6068 §2, of an internationalized domain in a mailto URI: \"When the internationalized domain name is used to compose a message, the name MUST be transformed to the Internationalizing Domain Names in Applications (IDNA) encoding [RFC5891] where appropriate\" - the report goes to the domain in A-labels, in RCPT TO and in To, and so to a server without SMTPUTF8 as well")]
        [Property("Finding", "T-20")]
        public async Task A_report_goes_to_an_internationalized_domain_in_A_labels(String Where, String Domain)
        {

            using var reporter = new Reporter().Publish("policy.test", $"v=TLSRPTv1; rua=mailto:tlsrpt@{Domain}");

            var report = (await reporter.Report()).Single();

            Assert.That(Where == "To" ? ReportMail.Headers(report.MessageContent)["To"] : report.EnvelopeTo.Single(),
                        Is.EqualTo("tlsrpt@xn--bcher-kva.test"),
                        report.MessageContent);

        }


        [TestCase("mailto:tlsrpt@b%C3%BCcher.test,mailto:tlsrpt@xn--bcher-kva.test", new[] { "tlsrpt@xn--bcher-kva.test" },            Category = TestCategories.KnownIssue, TestName = "A TLS report goes to each mailbox of rua: one mailbox, its domain in both forms")]
        [TestCase("mailto:tlsrpt@policy.test,mailto:tlsrpt@policy.test",             new[] { "tlsrpt@policy.test" },                   TestName = "A TLS report goes to each mailbox of rua: the same address twice (a guard)")]
        [TestCase("mailto:TLSRPT@policy.test,mailto:tlsrpt@policy.test",             new[] { "TLSRPT@policy.test", "tlsrpt@policy.test" }, TestName = "A TLS report goes to each mailbox of rua: two local-parts that differ in case (a guard)")]
        [Description("RFC 8460 §3, of several URIs in rua: the report goes to each; RFC 5890 §2.3.2.4: \"If the A-labels are equal in a case-independent comparison, then the labels are considered equivalent, no matter how they are represented\" - one mailbox gets one report; RFC 5321 §2.4: \"The local-part of a mailbox MUST BE treated as case sensitive\"")]
        [Property("Finding", "T-20")]
        public async Task A_report_goes_to_each_mailbox_of_rua(String Rua, String[] Addresses)
        {

            using var reporter = new Reporter().Publish("policy.test", $"v=TLSRPTv1; rua={Rua}");

            var queued = await reporter.Report();

            Assert.That(queued.SelectMany(mail => mail.EnvelopeTo), Is.EquivalentTo(Addresses));

        }

        #endregion

    }

}
