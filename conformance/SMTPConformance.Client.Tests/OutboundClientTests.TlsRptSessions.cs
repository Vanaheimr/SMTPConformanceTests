using System.Collections.Concurrent;
using System.Text.Json;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// Which sessions of the relay a TLS report (RFC 8460) counts, and what it says of the policy
    /// behind them: not the session the report itself went by (§3), but the one a next hop without
    /// STARTTLS led to (§4.3.1), and the attempt an MTA-STS policy in enforce mode kept from every MX
    /// host; the "mx-host" of an MTA-STS policy (§4.4); and the DKIM signature of the report mail (§5.3).
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// Queue a message, and have the relay deliver it to the smart host "localhost" - whose MTA-STS
        /// policy, if any, is in enforce mode, and whose certificate nobody vouches for.
        /// </summary>
        /// <param name="Script">The next hop.</param>
        /// <param name="Enforce">Whether there is that MTA-STS policy.</param>
        /// <param name="Report">Whether the message is a TLS report, or one of anybody else.</param>
        /// <param name="Signer">The DKIM signer of the relay, if any.</param>
        private static async Task<(QueuedMail Mail, IReadOnlyList<TlsRptEvent> Events, String Explanation)> Relay(SmtpServerScript  Script,
                                                                                                                  Boolean           Enforce,
                                                                                                                  Boolean           Report,
                                                                                                                  DkimSigner?       Signer = null)
        {

            await using var server = ScriptedSmtpServer.Start(Script);

            var dns     = new StubDnsClient();
            if (Enforce)
                MtaStsPolicyHost.Announce(dns, "localhost", StsPolicyId);

            var events  = new ConcurrentQueue<TlsRptEvent>();
            var log     = new CapturingLogger();
            var client  = new SMTPOutboundClient(ConfigFor(server) with {
                                                     SmartHost                   = "localhost",
                                                     RemoteCertificateValidator  = null,
                                                     MtaStsHttpHandler           = Enforce ? new MtaStsPolicyHost("localhost") { Policy = StsPolicy("enforce") } : null
                                                 },
                                                 Signer, dns, log, events.Enqueue);

            var queue   = new CapturingMailQueue();
            using var reporter = new TlsReporter(queue);

            var id      = Report
                              ? (await reporter.Report([ new TlsRptEvent("policy.test", TlsRptPolicyType.Sts, "mx.policy.test", "192.0.2.25", "198.51.100.1", false, "certificate-expired") ], queue)).Id
                              : (await new MailSender(queue, new CapturingLogger()).SendAsync(Envelope([ "tlsrpt@policy.test" ]))).Single();

            var mail    = await FirstAttempt(queue, id, client, server);

            return (mail, [ .. events ], $"{mail.Status} {mail.LastError}\nevents: {String.Join(", ", events)}\n--- client log ---\n{log}{Explain(server)}");

        }

        private static SmtpServerScript WithStartTls()
            => new () { Certificate = TestCertificate.CreateServerCertificate("localhost") };

        /// <summary>
        /// The policies of the report on these events.
        /// </summary>
        private static async Task<JsonElement> ReportedPolicy(IReadOnlyList<TlsRptEvent> Events)
        {

            var queue  = new CapturingMailQueue();
            using var reporter = new TlsReporter(queue);
            var report = await reporter.Report(Events, queue);

            return JsonDocument.Parse(ReportMail.Part(report.MessageContent, "application/tlsrpt+gzip").Gunzipped()).RootElement.
                       GetProperty("policies").EnumerateArray().Single();

        }

        /// <summary>
        /// A TLS report as it arrived at the next hop, signed by the reporting domain with the
        /// signer's default configuration; and the key it was signed with.
        /// </summary>
        private static async Task<(String Message, DkimKey Key)> SignedReport()
        {

            var key    = RsaKey("relay.hermod.test");
            var script = WithStartTls();

            var (mail, _, explanation) = await Relay(script, Enforce: false, Report: true, new DkimSigner(key.Config, new CapturingLogger()));

            Assert.That(mail.Status, Is.EqualTo(QueueItemStatus.Delivered), explanation);

            return (String.Concat(script.Transactions.Single().DataLines.
                                         Select(line => line.Latin1).
                                         Select(line => (line.StartsWith('.') ? line[1..] : line) + "\r\n")),
                    key);

        }

        /// <summary>
        /// A tag of the DKIM-Signature of the message, without its white space; null when it has none.
        /// </summary>
        private static String? DkimTag(String Message, String Name)
        {

            var tag = Regex.Match(ReportMail.Headers(Message)["DKIM-Signature"], $@"(?:^|;)\s*{Name}\s*=([^;]*)");

            return tag.Success
                       ? Regex.Replace(tag.Groups[1].Value, @"\s", "")
                       : null;

        }

        #endregion


        #region T-14: the session a TLS report went by (§3)

        [TestCase(false,  TestName = "The_session_of_a_TLS_report_is_not_in_the_next_one(over TLS)",                          Category = TestCategories.KnownIssue)]
        [TestCase(true,   TestName = "The_session_of_a_TLS_report_is_not_in_the_next_one(over TLS that fails the policy)",    Category = TestCategories.KnownIssue)]
        [Description("RFC 8460 §3: \"When sending failure reports via SMTP, Sending MTAs MUST deliver reports despite any TLS-related failures and SHOULD NOT include this SMTP session in the next report\" - or every report is the reason for another one, a day later")]
        [Property("Finding", "T-14")]
        public async Task The_session_of_a_TLS_report_is_not_in_the_next_one(Boolean Enforce)
        {

            var (mail, events, explanation) = await Relay(WithStartTls(), Enforce, Report: true);

            Assert.Multiple(() => {
                Assert.That(mail.Status,  Is.EqualTo(QueueItemStatus.Delivered),  explanation);
                Assert.That(events,       Is.Empty,                               explanation);
            });

        }


        [Test(Description = "RFC 8460 §3 (a guard): \"This may mean that the reports are delivered unencrypted\" - nor is a session without TLS that a report went by in the next one")]
        [Property("Finding", "T-14")]
        public async Task The_cleartext_session_of_a_TLS_report_is_not_in_the_next_one()
        {

            var (mail, events, explanation) = await Relay(new SmtpServerScript(), Enforce: false, Report: true);

            Assert.Multiple(() => {
                Assert.That(mail.Status,  Is.EqualTo(QueueItemStatus.Delivered),  explanation);
                Assert.That(events,       Is.Empty,                               explanation);
            });

        }


        [Test(Description = "RFC 8460 §4.2.1 (a guard): a message of anybody else to the same address, by the same way, is a session of the report")]
        [Property("Finding", "T-14")]
        public async Task The_session_of_a_message_that_is_no_TLS_report_is_in_the_next_one()
        {

            var (mail, events, explanation) = await Relay(WithStartTls(), Enforce: false, Report: false);

            Assert.Multiple(() => {
                Assert.That(mail.Status,                     Is.EqualTo(QueueItemStatus.Delivered),  explanation);
                Assert.That(events.Select(e => e.Success),   Is.EqualTo(new[] { true }),             explanation);
            });

        }

        #endregion

        #region T-15: the DKIM signature of a TLS report (§3, §5.3)

        [Test(Description = "RFC 8460 §5.3, of TLS-Report-Domain and TLS-Report-Submitter: \"These additional headers SHOULD be included in the DKIM [RFC6376] signature for the message\"")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "T-15")]
        public async Task The_DKIM_signature_of_a_TLS_report_covers_its_header_fields()
        {

            var (message, _) = await SignedReport();
            var signed       = DkimTag(message, "h")!.Split(':');

            Assert.Multiple(() => {
                Assert.That(signed, Has.Some.EqualTo("TLS-Report-Domain").   IgnoreCase, message);
                Assert.That(signed, Has.Some.EqualTo("TLS-Report-Submitter").IgnoreCase, message);
            });

        }


        [Test(Description = "RFC 8460 §3 (a guard): \"Reports sent via SMTP MUST contain a valid DomainKeys Identified Mail (DKIM) [RFC6376] signature by the reporting domain\"; \"DKIM signatures MUST NOT use the \"l=\" attribute\"")]
        [Property("Finding", "T-15")]
        public async Task A_TLS_report_has_a_valid_DKIM_signature_of_the_reporting_domain()
        {

            var (message, key) = await SignedReport();
            var signature      = TestDkimVerifier.Verify(message, new Dictionary<String, String> { [key.RecordName] = key.Record }).Single();

            Assert.Multiple(() => {
                Assert.That(signature.Domain,       Is.EqualTo("relay.hermod.test"),  message);
                Assert.That(signature.Valid,        Is.True,                          signature.Detail + "\n" + message);
                Assert.That(DkimTag(message, "l"),  Is.Null,                          message);
            });

        }

        #endregion

        #region T-16: the mx-host of an MTA-STS policy (§4.4)

        [TestCase("enforce",  "localhost|*.backup.test",  TestName = "The_mx_host_of_a_TLS_report_is_the_pattern_of_the_MTA_STS_policy(two patterns, one of them met)",  Category = TestCategories.KnownIssue)]
        [TestCase("testing",  "mx.other.test",            TestName = "The_mx_host_of_a_TLS_report_is_the_pattern_of_the_MTA_STS_policy(a pattern the MX host fails)",    Category = TestCategories.KnownIssue)]
        [Description("RFC 8460 §4.4: \"mx-host-pattern\": \"In the case where \"policy-type\" is \"sts\", it's the pattern of MX hostnames from the applied policy. It is provided as a JSON array of strings\" - not the hosts the relay connected to")]
        [Property("Finding", "T-16")]
        public async Task The_mx_host_of_a_TLS_report_is_the_pattern_of_the_MTA_STS_policy(String Mode, String Patterns)
        {

            var patterns = Patterns.Split('|');

            var (result, events, explanation) = await SendReported(new MtaStsPolicyHost("localhost") { Policy = StsPolicy(Mode, String.Join("\r\nmx: ", patterns)) },
                                                                   TrustCertificate: true);

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), explanation);

            var policy = (await ReportedPolicy(events)).GetProperty("policy");

            Assert.Multiple(() => {
                Assert.That(policy.GetProperty("policy-type").GetString(),                                        Is.EqualTo("sts"),           policy.ToString());
                Assert.That(policy.GetProperty("mx-host").EnumerateArray().Select(pattern => pattern.GetString()), Is.EquivalentTo(patterns),  policy.ToString());
            });

        }


        [Test(Description = "RFC 8460 §4.4 (a guard): \"receiving-mx-hostname\" is \"The hostname of the receiving MTA MX record with which the Sending MTA attempted to negotiate a STARTTLS connection\" - the host, not the pattern of the policy it fails")]
        [Property("Finding", "T-16")]
        public async Task The_receiving_mx_hostname_of_a_TLS_report_is_the_host_connected_to()
        {

            var (_, events, _) = await SendReported(new MtaStsPolicyHost("localhost") { Policy = StsPolicy("testing", "mx.other.test") },
                                                    TrustCertificate: true);

            var reported = await ReportedPolicy(events);

            Assert.That(reported.GetProperty("failure-details").EnumerateArray().Select(detail => detail.GetProperty("receiving-mx-hostname").GetString()),
                        Is.EqualTo(new[] { "localhost" }),
                        reported.ToString());

        }

        #endregion

        #region T-17: an MTA-STS policy in enforce mode that names no MX host

        [Test(Description = "RFC 8460 §1: the reports are there \"to share success and failure statistics with recipient domains\", of \"policy validation errors for both DANE [RFC6698] and MTA-STS [RFC8461]\"; RFC 8461 §6: \"to ensure that failures that indicate an active attack are discoverable\", and its Appendix B reports a host the policy does not match - the message waits, and the domain is told")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "T-17")]
        public async Task An_enforce_policy_that_names_no_MX_host_is_reported()
        {

            var (result, events, explanation) = await SendReported(new MtaStsPolicyHost("localhost") { Policy = StsPolicy("enforce", "mx.other.test") },
                                                                   TrustCertificate: true);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                  Is.EqualTo(SendStatus.TempFail),                        explanation);
                Assert.That(events.Select(e => (e.PolicyType, e.Success)),  Is.EqualTo(new[] { (TlsRptPolicyType.Sts, false) }),    explanation);
            });

        }


        [Test(Description = "RFC 8460 §4.2.1 (a guard): an enforce policy that names the MX host, and is met, is a success")]
        [Property("Finding", "T-17")]
        public async Task An_enforce_policy_that_names_the_MX_host_is_reported_as_a_success()
        {

            var (result, events, explanation) = await SendReported(new MtaStsPolicyHost("localhost") { Policy = StsPolicy("enforce") },
                                                                   TrustCertificate: true);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                  Is.EqualTo(SendStatus.Success),                         explanation);
                Assert.That(events.Select(e => (e.PolicyType, e.Success)),  Is.EqualTo(new[] { (TlsRptPolicyType.Sts, true) }),     explanation);
            });

        }

        #endregion

        #region T-18: a next hop without STARTTLS, and without a policy (§4.3.1)

        [TestCase(false,  TestName = "Without_a_policy_a_next_hop_without_STARTTLS_is_reported(not offered)",  Category = TestCategories.KnownIssue)]
        [TestCase(true,   TestName = "Without_a_policy_a_next_hop_without_STARTTLS_is_reported(refused)",      Category = TestCategories.KnownIssue)]
        [Description("RFC 8460 §4.3.1: \"starttls-not-supported: This indicates that the recipient MX did not support STARTTLS\"; §1: an attacker may delete \"parts of the SMTP session (such as the \"250 STARTTLS\" response)\", and \"Because such \"downgrade attacks\" are not necessarily apparent to the receiving MTA, this document defines a mechanism for sending domains to report on failures\" - a domain with a TLSRPT record and no policy is told, too")]
        [Property("Finding", "T-18")]
        public async Task Without_a_policy_a_next_hop_without_STARTTLS_is_reported(Boolean Offered)
        {

            var script = Offered
                             ? new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate("localhost"), StartTlsReply = "454 4.7.0 TLS not available due to temporary reason" }
                             : new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);

            var (result, events, explanation) = await SendThrough(server, Envelope([ "you@outbound.test" ]));

            Assert.Multiple(() => {
                Assert.That(result.Status,                                                 Is.EqualTo(SendStatus.Success),  "without a policy the mail goes " + explanation);
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),  Is.EqualTo(new[] { (TlsRptPolicyType.NoPolicyFound, false, (String?) "starttls-not-supported") }),  explanation);
            });

        }


        [Test(Description = "RFC 8460 §4.3.3 (a guard): a TLS handshake that fails, and the session without TLS the message then goes by, are one failure to negotiate TLS - not another one for want of STARTTLS")]
        [Property("Finding", "T-18")]
        public async Task A_failed_handshake_and_the_session_without_TLS_after_it_are_one_failure()
        {

            await using var server = ScriptedSmtpServer.Start(WithBroken(BrokenHandshake.Alert));

            var (result, events, explanation) = await SendThrough(server, Envelope([ "you@outbound.test" ]));

            Assert.Multiple(() => {
                Assert.That(result.Status,                                                 Is.EqualTo(SendStatus.Success),  explanation);
                Assert.That(events.Select(e => (e.PolicyType, e.Success, e.FailureType)),  Is.EqualTo(new[] { (TlsRptPolicyType.NoPolicyFound, false, (String?) "validation-failure") }),      explanation);
            });

        }

        #endregion

    }

}
