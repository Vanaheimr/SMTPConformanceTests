using System.Text.Json;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// Who a TLS report (RFC 8460) is from - its DKIM signature, the domain of its contact-info -
    /// and how long it is tried.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// A TLS report of tls-reports@relay.hermod.test, queued Age ago, at the first attempt to
        /// deliver it.
        /// </summary>
        private static async Task<(QueuedMail Mail, String Explanation)> ReportQueued(SmtpServerScript  Script,
                                                                                      DkimSigner?       Signer,
                                                                                      TimeSpan          Age,
                                                                                      Boolean           IsTlsReport = true)
        {

            await using var server = ScriptedSmtpServer.Start(Script);

            var log      = new CapturingLogger();
            var client   = new SMTPOutboundClient(ConfigFor(server) with { SmartHost = "localhost" }, Signer, new StubDnsClient(), log);

            var reports  = new CapturingMailQueue();
            using var reporter = new TlsReporter(reports);
            var report   = await reporter.Report([ new TlsRptEvent("policy.test", TlsRptPolicyType.Sts, "mx.policy.test", "192.0.2.25", "198.51.100.1", false, "certificate-expired") ], reports);

            var queue    = new CapturingMailQueue();
            await queue.EnqueueAsync(Aged(report, Age, IsTlsReport));

            var mail     = await FirstAttempt(queue, report.Id, client, server);

            return (mail, $"{mail.Status} {mail.LastError}\n--- client log ---\n{log}{Explain(server)}");

        }

        /// <summary>
        /// A queued message as the file queue would read it that wrote it Age ago.
        /// </summary>
        private static QueuedMail Aged(QueuedMail Mail, TimeSpan Age, Boolean IsTlsReport)
        {

            var json = JsonSerializer.SerializeToNode(Mail)!.AsObject();

            json[nameof(QueuedMail.QueuedAt)]     = DateTimeOffset.UtcNow - Age;
            json[nameof(QueuedMail.IsTlsReport)]  = IsTlsReport;

            return json.Deserialize<QueuedMail>()!;

        }

        private static DkimSigner SignerOf(String Domain)
            => new (RsaKey(Domain).Config, new CapturingLogger());

        #endregion


        #region T-21: a report without a signature of the reporting domain (§3)

        [TestCase(null,          TestName = "No TLS report goes out without a DKIM signature")]
        [TestCase("other.test",  TestName = "No TLS report goes out with the DKIM signature of another domain alone")]
        [Description("RFC 8460 §3: \"Reports sent via SMTP MUST contain a valid DomainKeys Identified Mail (DKIM) [RFC6376] signature by the reporting domain. Reports lacking such a signature MUST be ignored by the recipient\" - a relay that cannot sign the report of relay.hermod.test for it does not send it")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "T-21")]
        public async Task A_TLS_report_that_cannot_be_signed_is_not_sent(String? SigningDomain)
        {

            var script = new SmtpServerScript();
            var (mail, explanation) = await ReportQueued(script, SigningDomain is not null ? SignerOf(SigningDomain) : null, TimeSpan.Zero);

            Assert.Multiple(() => {
                Assert.That(script.Transactions.Count(transaction => transaction.DataLines.Count > 0),  Is.Zero,                                     explanation);
                Assert.That(mail.Status,                                                                Is.Not.EqualTo(QueueItemStatus.Delivered),   explanation);
            });

        }


        [TestCase("relay.hermod.test",  true,   TestName = "A TLS report with the signature of its domain goes out (a guard for T-21)")]
        [TestCase("hermod.test",        true,   TestName = "A TLS report with the signature of its organization goes out (a guard for T-21)")]
        [TestCase("other.test",         false,  TestName = "A message that is no TLS report goes out with any signature (a guard for T-21)")]
        [TestCase(null,                 false,  TestName = "A message that is no TLS report goes out without a signature (a guard for T-21)")]
        [Description("RFC 8460 §3: the signature of \"the reporting domain\" - and it is asked for in TLS reports alone")]
        [Property("Finding", "T-21")]
        public async Task A_TLS_report_that_is_signed_is_sent(String? SigningDomain, Boolean IsTlsReport)
        {

            var script = new SmtpServerScript();
            var (mail, explanation) = await ReportQueued(script, SigningDomain is not null ? SignerOf(SigningDomain) : null, TimeSpan.Zero, IsTlsReport);

            Assert.That(mail.Status, Is.EqualTo(QueueItemStatus.Delivered), explanation);

        }

        #endregion

        #region T-22: how long a report is tried (§5.5)

        [TestCase(25,  true,   true,   Category = TestCategories.KnownIssue, TestName = "A TLS report refused for now a day after it was queued is given up on")]
        [TestCase(23,  true,   false,                                        TestName = "A TLS report refused for now within a day is tried again (a guard for T-22)")]
        [TestCase(25,  false,  false,                                        TestName = "A message refused for now a day after it was queued is tried again (a guard for T-22)")]
        [Description("RFC 8460 §5.5: \"In the event of a delivery failure, regardless of the delivery method, a sender SHOULD attempt redelivery for up to 24 hours after the initial attempt\" - a SHOULD; RFC 5321 §4.5.4.1, for mail: \"the give-up time generally needs to be at least 4-5 days\"")]
        [Property("Finding", "T-22")]
        public async Task A_TLS_report_is_tried_for_a_day(Int32 Hours, Boolean IsTlsReport, Boolean GivenUp)
        {

            var script = new SmtpServerScript { MailReply = "451 4.3.0 Not now" };
            var (mail, explanation) = await ReportQueued(script, SignerOf("relay.hermod.test"), TimeSpan.FromHours(Hours), IsTlsReport);

            Assert.That(mail.Status,
                        GivenUp ? Is.EqualTo(QueueItemStatus.Failed) : Is.EqualTo(QueueItemStatus.Pending).Or.EqualTo(QueueItemStatus.Deferred),
                        explanation);

        }

        #endregion

        #region T-23: the domain of the contact-info (§5.1, §5.3)

        [TestCase("tls-admin@hermod.test",              "hermod.test",        Category = TestCategories.KnownIssue)]
        [TestCase("tls-admin@bücher.test",              "xn--bcher-kva.test", Category = TestCategories.KnownIssue)]
        [TestCase("postmaster@relay.hermod.test",       "relay.hermod.test")]
        [Description("RFC 8460 §5.3: \"The \"TLS-Report-Submitter\" value MUST match the value found in the domain [RFC5321] of the \"contact-info\" from the report body\"; §5.1, of the sender in the filename: \"this is used as the domain for the `contact-info` address in the report body\"")]
        [Property("Finding", "T-23")]
        public async Task The_submitter_of_a_TLS_report_is_the_domain_of_its_contact_info(String ContactInfo, String Submitter)
        {

            var queue   = new CapturingMailQueue();
            using var reporter = new TlsReporter(queue, ContactInfo);
            var message = (await reporter.Report([ new TlsRptEvent("policy.test", TlsRptPolicyType.Sts, "mx.policy.test", "192.0.2.25", "198.51.100.1", false, "certificate-expired") ], queue)).MessageContent;

            var part    = ReportMail.Part(message, "application/tlsrpt+gzip");
            var contact = JsonDocument.Parse(part.Gunzipped()).RootElement.GetProperty("contact-info").GetString()!;

            Assert.Multiple(() => {
                Assert.That(ReportMail.Headers(message)["TLS-Report-Submitter"],  Is.EqualTo(Submitter),            message);
                Assert.That(contact,                                              Does.EndWith("@" + Submitter),    "contact-info");
                Assert.That(message,                                              Does.Contain($"filename=\"{Submitter}!policy.test!"));
            });

        }

        #endregion

    }

}
