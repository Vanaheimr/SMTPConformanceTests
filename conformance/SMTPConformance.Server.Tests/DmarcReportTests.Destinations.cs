using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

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
        /// The reports of policy.test, or of another domain, of a kind: "aggregate" or
        /// "failure".
        /// </summary>
        private static async Task<IReadOnlyList<QueuedMail>> ReportsTo(Reporter Reporter, String Kind, String Uris, String PolicyDomain = "policy.test")

            => Kind switch {

                   "failure"  => await FailureReport(Reporter, FailedEvaluation(Ruf: Uris) with { HeaderFromDomain = PolicyDomain, PolicyDomain = PolicyDomain }),

                   _          => await Reporter.Aggregate(Evaluation(Rua: Uris) with { HeaderFromDomain = PolicyDomain, PolicyDomain = PolicyDomain })

               };


        #region R-26: a report address with an internationalized domain

        [TestCase("aggregate", "RCPT TO", InTheUri)]
        [TestCase("aggregate", "To",      InTheUri)]
        [TestCase("failure",   "RCPT TO", InTheUri)]
        [TestCase("failure",   "To",      InTheUri)]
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


        [TestCase("aggregate", InTheUri)]
        [TestCase("failure",   InTheUri)]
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


        [TestCase(InTheUri)]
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

        [TestCase("mailto:DMARC@policy.test,mailto:dmarc@policy.test", new[] { "DMARC@policy.test", "dmarc@policy.test" }, TestName = "A report goes to each mailbox of rua: two local-parts that differ in case")]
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
        public async Task A_mailbox_named_in_both_forms_gets_one_report()
        {

            using var reporter = new Reporter();
            reporter.Authorize("policy.test", "xn--bcher-kva.test");
            reporter.Authorize("policy.test", "bücher.test");

            var queued = await reporter.Aggregate(Evaluation(Rua: $"mailto:dmarc@{InTheUri},mailto:dmarc@{InTheDns}"));

            Assert.That(queued, Has.Count.EqualTo(1), String.Join(", ", queued.SelectMany(mail => mail.EnvelopeTo)));

        }

        #endregion

    }

}
