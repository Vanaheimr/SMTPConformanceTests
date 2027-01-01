using System.Net;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// Where a DMARC report goes: the addresses of rua and ruf, as the domain owner wrote them in
    /// its record. A mailto URI is ASCII, and may have an internationalized domain in it all the
    /// same: RFC 6068 §2, "Percent-encoding can be used in the &lt;domain&gt; part of an
    /// &lt;addr-spec&gt; in order to denote an internationalized domain name".
    /// </summary>
    public sealed partial class DmarcReportTests
    {

        // "bücher.test", as a mailto URI has it and as the DNS has it.
        private const String InTheUri = "b%C3%BCcher.test";
        private const String InTheDns = "xn--bcher-kva.test";

        /// <summary>
        /// The reports of policy.test, or of another domain, of a kind: "aggregate", "failure", or
        /// the "error" report of RFC 7489 §7.2.2.
        /// </summary>
        private static async Task<IReadOnlyList<QueuedMail>> ReportsTo(Reporter Reporter, String Kind, String Uris, String PolicyDomain = "policy.test")

            => Kind switch {

                   "failure"  => await FailureReport(Reporter, FailedEvaluation(Ruf: Uris) with { HeaderFromDomain = PolicyDomain, PolicyDomain = PolicyDomain }),

                   _          => await Reporter.Aggregate(Evaluation(Rua: Uris) with { HeaderFromDomain = PolicyDomain, PolicyDomain = PolicyDomain })

               };


        #region R-26: a report address with an internationalized domain

        [TestCase("aggregate", "RCPT TO", InTheUri, Category = TestCategories.KnownIssue)]
        [TestCase("aggregate", "To",      InTheUri, Category = TestCategories.KnownIssue)]
        [TestCase("failure",   "RCPT TO", InTheUri, Category = TestCategories.KnownIssue)]
        [TestCase("failure",   "To",      InTheUri, Category = TestCategories.KnownIssue)]
        [TestCase("aggregate", "RCPT TO", InTheDns)]
        [TestCase("aggregate", "To",      InTheDns)]
        [TestCase("failure",   "RCPT TO", InTheDns)]
        [TestCase("failure",   "To",      InTheDns)]
        [Description("RFC 6068 §2, of an internationalized domain in a mailto URI: \"When the internationalized domain name is used to compose a message, the name MUST be transformed to the Internationalizing Domain Names in Applications (IDNA) encoding [RFC5891] where appropriate\"; RFC 8616 §6, of the addresses in rua and ruf: they \"still have to be conventional addresses, not internationalized addresses\" - the report goes to the domain in A-labels, in RCPT TO and in To, and so to a server without SMTPUTF8 as well")]
        [Property("Finding", "R-26")]
        public async Task A_report_goes_to_an_internationalized_domain_in_A_labels(String Kind, String Where, String Domain)
        {

            using var reporter = new Reporter();

            // The destination's consent under either name: whether that is found is R-27.
            reporter.Authorize("policy.test", "xn--bcher-kva.test");
            reporter.Authorize("policy.test", "bücher.test");

            var report = (await ReportsTo(reporter, Kind, $"mailto:dmarc@{Domain}")).Single();

            Assert.That(Where == "To" ? ReportMail.Headers(report.MessageContent)["To"] : report.EnvelopeTo.Single(),
                        Is.EqualTo("dmarc@xn--bcher-kva.test"),
                        report.MessageContent);

        }

        #endregion


        #region R-27: the destination's consent, its domain internationalized

        [TestCase("aggregate", InTheUri)]
        [TestCase("failure",   InTheUri)]
        [TestCase("aggregate", InTheDns)]
        [TestCase("failure",   InTheDns)]
        [Description("RFC 7489 §7.1: the consent of a destination is asked for when its Organizational Domain \"is not identical to\" the policy domain's; RFC 8616 §6: \"Section 7.1 of [RFC7489] is similarly updated to say that all U-labels in domains being handled are converted to A-labels before further processing\" - a domain's own address needs nobody's consent, whichever way the record writes it (guards)")]
        [Property("Finding", "R-27")]
        public async Task A_domains_own_address_needs_no_consent(String Kind, String Domain)
        {

            using var reporter = new Reporter();

            var queued = await ReportsTo(reporter, Kind, $"mailto:dmarc@{Domain}", PolicyDomain: "xn--bcher-kva.test");

            Assert.That(queued, Has.Count.EqualTo(1), $"DNS queries: {String.Join(", ", reporter.Dns.Queries)}");

        }


        [TestCase("aggregate", InTheUri, Category = TestCategories.KnownIssue)]
        [TestCase("failure",   InTheUri, Category = TestCategories.KnownIssue)]
        [TestCase("aggregate", InTheDns)]
        [TestCase("failure",   InTheDns)]
        [Description("RFC 7489 §7.1: \"Query the DNS for a TXT record at the constructed name\", <policy domain>._report._dmarc.<destination host>; RFC 8616 §6: \"all U-labels in domains being handled are converted to A-labels before further processing\" - the consent the destination published is found under its A-labels")]
        [Property("Finding", "R-27")]
        public async Task The_consent_of_a_destination_is_found_under_its_A_labels(String Kind, String Domain)
        {

            using var reporter = new Reporter();
            reporter.Authorize("policy.test", "xn--bcher-kva.test");

            var queued = await ReportsTo(reporter, Kind, $"mailto:dmarc@{Domain}");

            Assert.That(queued, Has.Count.EqualTo(1), $"DNS queries: {String.Join(", ", reporter.Dns.Queries)}");

        }


        [TestCase(InTheUri, Category = TestCategories.KnownIssue)]
        [TestCase(InTheDns)]
        [Description("RFC 7489 §7.1, of a rua in the destination's own record: \"replace the corresponding value extracted from the domain's DMARC policy record with the one found in this record\", and \"the overriding URI MUST use the same destination host from the first step\" - it is the same host in either form: RFC 5890 §2.3.2.4, \"If the A-labels are equal in a case-independent comparison, then the labels are considered equivalent, no matter how they are represented\"")]
        [Property("Finding", "R-27")]
        public async Task The_destinations_own_rua_may_name_its_host_in_either_form(String Domain)
        {

            using var reporter = new Reporter();
            reporter.Authorize("policy.test", "xn--bcher-kva.test", $"v=DMARC1; rua=mailto:policy-test@{Domain}");

            var queued = await reporter.Aggregate(Evaluation(Rua: $"mailto:dmarc@{InTheDns}"));

            Assert.That(queued.Select(mail => mail.EnvelopeTo.Single().Split('@')[0]), Is.EqualTo(new[] { "policy-test" }));

        }


        [TestCase("aggregate", InTheUri, "")]
        [TestCase("failure",   InTheUri, "")]
        [TestCase("aggregate", InTheUri, "v=DMARC1; rua=mailto:dmarc@elsewhere.test")]
        [Description("RFC 7489 §7.1: where the algorithm \"fails to confirm that the external reporting was authorized by the Report Receiver, the URI MUST be ignored\", and with an overriding URI on another host \"the Mail Receiver generating the report MUST NOT generate a report to either the original or the override URI\" - of an internationalized destination as of any other (guards)")]
        [Property("Finding", "R-27")]
        public async Task An_internationalized_destination_without_consent_gets_no_report(String Kind, String Domain, String Consent)
        {

            using var reporter = new Reporter();

            if (Consent.Length > 0)
                reporter.Authorize("policy.test", "xn--bcher-kva.test", Consent);

            Assert.That(await ReportsTo(reporter, Kind, $"mailto:dmarc@{Domain}"), Is.Empty);

        }

        #endregion


        #region R-28: two mailboxes, or one

        [TestCase("mailto:DMARC@policy.test,mailto:dmarc@policy.test", new[] { "DMARC@policy.test", "dmarc@policy.test" }, Category = TestCategories.KnownIssue, TestName = "A report goes to each mailbox of rua: two local-parts that differ in case")]
        [TestCase("mailto:dmarc@policy.test,mailto:dmarc@policy.test", new[] { "dmarc@policy.test" },                      TestName = "A report goes to each mailbox of rua: the same address twice (a guard)")]
        [TestCase("mailto:dmarc@policy.test,mailto:dmarc@POLICY.test", new[] { "dmarc@policy.test" },                      TestName = "A report goes to each mailbox of rua: one address, its domain in another case (a guard)")]
        [TestCase("mailto:dmarc@policy.test,mailto:abuse@policy.test", new[] { "dmarc@policy.test", "abuse@policy.test" }, TestName = "A report goes to each mailbox of rua: two addresses (a guard)")]
        [Description("RFC 7489 §7.2.1: \"An attempt MUST be made to deliver an aggregate report to every remaining URI\"; RFC 5321 §2.4: \"The local-part of a mailbox MUST BE treated as case sensitive\", and a domain is not - DMARC@ and dmarc@ are two mailboxes, dmarc@policy.test and dmarc@POLICY.test are one")]
        [Property("Finding", "R-28")]
        public async Task A_report_goes_to_each_mailbox_of_rua(String Rua, String[] Addresses)
        {

            using var reporter = new Reporter();

            var queued = await reporter.Aggregate(Evaluation(Rua: Rua));

            Assert.That(queued.SelectMany(mail => mail.EnvelopeTo), Is.EquivalentTo(Addresses));

        }


        [Test(Description = "RFC 5890 §2.3.2.4: \"If the A-labels are equal in a case-independent comparison, then the labels are considered equivalent, no matter how they are represented\" - one mailbox, its domain written in both forms, gets one report. No requirement of RFC 7489")]
        [Property("Finding", "R-28")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_mailbox_named_in_both_forms_gets_one_report()
        {

            using var reporter = new Reporter();
            reporter.Authorize("policy.test", "xn--bcher-kva.test");
            reporter.Authorize("policy.test", "bücher.test");

            var queued = await reporter.Aggregate(Evaluation(Rua: $"mailto:dmarc@{InTheUri},mailto:dmarc@{InTheDns}"));

            Assert.That(queued, Has.Count.EqualTo(1), String.Join(", ", queued.SelectMany(mail => mail.EnvelopeTo)));

        }

        #endregion


        #region R-29: the error report

        /// <summary>
        /// The error reports on an aggregate report of policy.test that is too large for every one
        /// of its destinations, each of which takes three kilobytes.
        /// </summary>
        private static async Task<IReadOnlyList<QueuedMail>> ErrorReports(Int32 Destinations)
        {

            using var reporter = new Reporter();

            var evaluation = Evaluation(Rua: String.Join(",", Enumerable.Range(10, Destinations).Select(i => $"mailto:aggregate-reports-{i}@mail-{i}.reports.policy.test!3k")));

            // A row for every client: 1000 of them, whose addresses do not compress well.
            foreach (var i in Enumerable.Range(0, 1000))
                reporter.Service.RecordInbound(evaluation, new IPAddress([ 198, (Byte) (18 + i % 2), (Byte) (i * 197 % 251), (Byte) (i * 89 % 241) ]));

            await reporter.Service.GenerateAndSendAggregatesAsync(CancellationToken.None);

            return [ .. reporter.Queue.Queued ];

        }

        [TestCase("Report-Date",    @"[A-Z][a-z]{2}, [0-9]{2} [A-Z][a-z]{2} [0-9]{4} [0-9:]{8} \+0000")]
        [TestCase("Report-Domain",  @"policy\.test")]
        [TestCase("Report-ID",      @"<[^<>@\s]+@mx\.hermod\.test>")]
        [TestCase("Report-Size",    @"[0-9]+")]
        [TestCase("Submitter",      @"mx\.hermod\.test")]
        [TestCase("Submitting-URI", @"mailto:aggregate-reports-10@mail-10\.reports\.policy\.test,\s*mailto:aggregate-reports-11@mail-11\.reports\.policy\.test")]
        [Description("RFC 7489 §7.2.1: when \"all provided URIs specify size limits exceeded by the generated record\", the Mail Receiver \"SHOULD send a short report\"; §7.2.2: \"A text/plain part MUST be included that contains field-value pairs\", and \"The fields required\" are Report-Date, Report-Domain, Report-ID, Report-Size, Submitter and Submitting-URI (guards)")]
        [Property("Finding", "R-29")]
        public async Task An_error_report_has_the_fields_it_needs(String Field, String Value)
        {

            var reports = await ErrorReports(Destinations: 2);

            Assert.Multiple(() => {

                Assert.That(reports, Has.Count.EqualTo(2));

                foreach (var report in reports)
                {
                    Assert.That(ReportMail.Headers(report.MessageContent)["Content-Type"], Does.StartWith("text/plain"));
                    Assert.That(report.MessageContent,                                     Does.Match($@"(?m)^{Field}: {Value}\r$"));
                }

            });

        }


        [TestCase(20, Category = TestCategories.KnownIssue)]
        [TestCase(2)]
        [Description("RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters\", and RFC 5321 §4.5.3.1.6: a text line has 1000 octets with its CRLF - the error report on a domain with many destinations has the URI of each in Submitting-URI, \"The URI(s) to which the Mail Receiver tried, but failed, to submit the report\" (RFC 7489 §7.2.2), and is a message every server takes")]
        [Property("Finding", "R-29")]
        public async Task An_error_report_has_no_line_of_more_than_998_characters(Int32 Destinations)
        {

            var reports = await ErrorReports(Destinations);

            Assert.That(reports, Has.Count.EqualTo(Destinations));

            Assert.Multiple(() => {

                Assert.That(reports.SelectMany(report => report.MessageContent.Split("\r\n")).Max(line => line.Length),
                            Is.LessThanOrEqualTo(998), reports[0].MessageContent);

                Assert.That(reports.Select(report => Regex.Matches(report.MessageContent, @"mailto:aggregate-reports-[0-9]+@").Select(uri => uri.Value).Distinct().Count()),
                            Is.All.EqualTo(Destinations), reports[0].MessageContent);

            });

        }

        #endregion

    }

}
