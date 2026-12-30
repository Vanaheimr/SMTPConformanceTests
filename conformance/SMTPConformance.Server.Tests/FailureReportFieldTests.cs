using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The fields of a failure report on what the receiver found. RFC 7489 §7.3: failure reports
    /// are ARF "as augmented by Authentication Failure Reporting [RFC6591]". Driven over the wire:
    /// the server, set to send DMARC reports, takes a message under a policy with ruf= and the fo=
    /// given, and the report it queues for relay is read.
    /// </summary>
    [TestFixture]
    public sealed class FailureReportFieldTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableDmarcReporting = true };


        #region Setup

        /// <summary>
        /// A domain of its own for one test - the server keeps a budget of failure reports per
        /// policy domain and hour - whose DMARC policy asks for the failure reports of the fo= given
        /// to ruf@ the domain.
        /// </summary>
        private String PolicyDomain(String Prefix, String Fo)
        {

            var domain = $"{Prefix}-{Guid.NewGuid():N}.test";

            Publish("_dmarc." + domain, $"v=DMARC1; p=none; fo={Fo}; ruf=mailto:ruf@{domain}");

            return domain;

        }

        /// <summary>
        /// A TXT record at the name.
        /// </summary>
        private void Publish(String Name, String Text)
            => Server.Dns.Answer(Name, DNSResourceRecordTypes.TXT, new TXT(DNSServiceName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), Text));

        /// <summary>
        /// A message from news@ the domain to alice@hermod.test.
        /// </summary>
        private static String Message(String Domain)

            => $"From: <news@{Domain}>\r\n" +
               "To: <alice@hermod.test>\r\n" +
               "Subject: a message to report\r\n" +
               "Date: Thu, 26 Nov 2026 10:00:00 +0000\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@{Domain}>\r\n" +
               "\r\n" +
               "Hello.\r\n";

        /// <summary>
        /// Delivers the message, as news@ the domain, by mx.client.example.
        /// </summary>
        private async Task Deliver(String Domain, String Message)
        {

            await using var client = await Server.ConnectAndEhloAsync("mx.client.example");

            Assert.That((await client.CommandAsync($"MAIL FROM:<news@{Domain}>")).Code,  Is.EqualTo(250), Explain(client));
            Assert.That((await client.CommandAsync("RCPT TO:<alice@hermod.test>")).Code, Is.EqualTo(250), Explain(client));

            var (_, final) = await client.DataAsync(Message);

            Assert.That(final?.Code, Is.EqualTo(250), Explain(client));

        }

        /// <summary>
        /// The machine-readable part of the one failure report queued to ruf@ the domain - waited
        /// for, as failure reports are queued after the end of data is answered.
        /// </summary>
        private async Task<String> FeedbackReportedTo(String Domain)
        {

            IReadOnlyList<QueuedMail> Reports()
                => [ .. Server.Queue.Queued.Where(mail => mail.EnvelopeTo.Contains($"ruf@{Domain}", StringComparer.OrdinalIgnoreCase)) ];

            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (Reports().Count == 0 && DateTime.UtcNow < deadline)
                await Task.Delay(50);

            var reports = Reports();
            Assert.That(reports, Has.Count.EqualTo(1), $"one failure report\n--- server log ---\n{Server.Log}");

            return ReportMail.Part(reports[0].MessageContent, "message/feedback-report").Text;

        }

        /// <summary>
        /// The values of the fields of the name, unfolded.
        /// </summary>
        private static IReadOnlyList<String> Fields(String Feedback, String Name)
            => [ .. Regex.Matches(Regex.Replace(Feedback, @"\r\n[ \t]", " "), $@"^{Regex.Escape(Name)}:[ \t]*(?<value>[^\r\n]*)", RegexOptions.Multiline | RegexOptions.IgnoreCase).
                          Select(match => match.Groups["value"].Value.Trim()) ];

        /// <summary>
        /// The failure type of the Auth-Failure field, in small letters, a comment after it left out.
        /// </summary>
        private static String AuthFailure(String Feedback)
        {

            var field = Fields(Feedback, "Auth-Failure");

            Assert.That(field, Has.Count.EqualTo(1), $"one Auth-Failure field\n{Feedback}");

            return Regex.Match(field[0], @"^[^\s(]*").Value.ToLowerInvariant();

        }

        /// <summary>
        /// The domains the SPF-DNS fields name - RFC 6591 §4: "SPF-DNS:" ( "txt" / "spf" ) ":"
        /// domain ":" quoted-string - in small letters.
        /// </summary>
        private static IReadOnlyList<String> SpfDnsDomains(String Feedback)
            => [ .. Fields(Feedback, "SPF-DNS").Select(value => value.Split(':')[1].Trim().ToLowerInvariant()) ];

        #endregion


        #region R-15: the failure type of a DKIM failure report

        // RFC 7489 §6.3, fo=d: "Generate a DKIM failure report if the message had a signature that
        // failed evaluation". RFC 6591 §3.3 tells the ways a signature fails apart: "bodyhash: The
        // body hash in the signature and the body hash computed by the verifier did not match",
        // "revoked: The DKIM key referenced by the signature on the message has been revoked",
        // "signature: The DKIM signature on the message did not successfully verify against the
        // header hash and public key".

        [Test(Description = "RFC 6591 §3.3: \"bodyhash: The body hash in the signature and the body hash computed by the verifier did not match\" - a line added to the body after signing; Appendix B shows such a report: \"Auth-Failure: bodyhash\"")]
        [Property("Finding", "R-15")]
        public async Task A_DKIM_failure_report_on_a_body_changed_after_signing_says_bodyhash()
        {

            var domain = PolicyDomain("bodyhash", "d");

            using var key = new TestDkimKey(domain);
            Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record());

            await Deliver(domain, key.Sign(Message(domain)) + "A line nobody signed.\r\n");

            Assert.That(AuthFailure(await FeedbackReportedTo(domain)), Is.EqualTo("bodyhash"));

        }


        [Test(Description = "RFC 6591 §3.3: \"revoked: The DKIM key referenced by the signature on the message has been revoked\" - RFC 6376 §3.6.1: \"An empty value means that this public key has been revoked\", the key record \"v=DKIM1; k=rsa; p=\"")]
        [Property("Finding", "R-15")]
        public async Task A_DKIM_failure_report_on_a_revoked_key_says_revoked()
        {

            var domain = PolicyDomain("revoked", "d");

            using var key = new TestDkimKey(domain);
            Publish(key.RecordName, "v=DKIM1; k=rsa; p=");

            await Deliver(domain, key.Sign(Message(domain)));

            Assert.That(AuthFailure(await FeedbackReportedTo(domain)), Is.EqualTo("revoked"));

        }


        [Test(Description = "RFC 6591 §3.3: \"signature: The DKIM signature on the message did not successfully verify against the header hash and public key\" - a signed Subject changed after signing, the body as signed (a guard for R-15)")]
        [Property("Finding", "R-15")]
        public async Task A_DKIM_failure_report_on_a_header_changed_after_signing_says_signature()
        {

            var domain = PolicyDomain("signature", "d");

            using var key = new TestDkimKey(domain);
            Server.Dns.Answer(key.RecordName, DNSResourceRecordTypes.TXT, key.Record());

            await Deliver(domain, key.Sign(Message(domain)).Replace("Subject: a message to report", "Subject: a changed message"));

            Assert.That(AuthFailure(await FeedbackReportedTo(domain)), Is.EqualTo("signature"));

        }

        #endregion

        #region R-16: an SPF-DNS field for every SPF record used

        // RFC 6591 §3.2.6, "Required for SPF Reports": "SPF-DNS: This field MUST appear once for
        // every SPF record [SPF] used to obtain the SPF result. It MUST include the DNS RRTYPE used,
        // the DNS domain from which the record was retrieved, and the content of that record."
        // RFC 7489 §7.3.1 has SPF-DNS REQUIRED in a DMARC failure report too. The client connects
        // from the loopback address, which no record here names: SPF says softfail (~all) - a fail
        // (-all) the server answers at MAIL FROM with 550, and there is no message to report.

        public static IEnumerable<TestCaseData> SpfRecordsUsed()
        {

            TestCaseData Case(String Name, String Fo, String Record, String Second, String SecondRecord)
                => new TestCaseData(Fo, Record, Second, SecondRecord).SetName($"A failure report has an SPF-DNS field for every SPF record used: {Name}")
                                                                     .SetProperty("Finding", "R-16");

            // RFC 7208 §6.1: "the redirect modifier ... the result of evaluating the new domain's
            // record is the result" - the record at the domain and the one it redirects to.
            yield return Case("redirect=, an SPF failure report (fo=s)",   "s", "v=spf1 redirect=_spf.{0}",       "_spf.{0}", "v=spf1 ip4:192.0.2.1 ~all");

            // RFC 7208 §5.2: include: evaluates the record of the domain named - no match there, and
            // the ~all of the first record is the result.
            yield return Case("include:, an SPF failure report (fo=s)",    "s", "v=spf1 include:_spf.{0} ~all",   "_spf.{0}", "v=spf1 ip4:192.0.2.1 ~all");

            yield return Case("redirect=, a DMARC failure report (fo=0)",  "0", "v=spf1 redirect=_spf.{0}",       "_spf.{0}", "v=spf1 ip4:192.0.2.1 ~all");

        }

        [TestCaseSource(nameof(SpfRecordsUsed))]
        [Description("RFC 6591 §3.2.6: \"SPF-DNS: This field MUST appear once for every SPF record [SPF] used to obtain the SPF result\" - the record at the domain of MAIL FROM and the one its redirect= or include: names, each its own field")]
        public async Task A_failure_report_has_an_SPF_DNS_field_for_every_SPF_record_used(String Fo, String Record, String Second, String SecondRecord)
        {

            var domain = PolicyDomain("spfdns", Fo);
            var second = String.Format(Second, domain);

            Publish(domain, String.Format(Record, domain));
            Publish(second, SecondRecord);

            await Deliver(domain, Message(domain));

            var feedback = await FeedbackReportedTo(domain);

            Assert.That(SpfDnsDomains(feedback), Is.EquivalentTo(new[] { domain, second }), feedback);

        }


        [Test(Description = "RFC 6591 §3.2.6: \"SPF-DNS: This field MUST appear once for every SPF record [SPF] used to obtain the SPF result\" - a record with neither include: nor redirect=, one SPF-DNS field (a guard for R-16)")]
        [Property("Finding", "R-16")]
        public async Task A_failure_report_on_one_SPF_record_has_one_SPF_DNS_field()
        {

            var domain = PolicyDomain("spfone", "s");

            Publish(domain, "v=spf1 ip4:192.0.2.1 ~all");

            await Deliver(domain, Message(domain));

            var feedback = await FeedbackReportedTo(domain);

            Assert.That(SpfDnsDomains(feedback), Is.EqualTo(new[] { domain }), feedback);

        }

        #endregion

    }

}
