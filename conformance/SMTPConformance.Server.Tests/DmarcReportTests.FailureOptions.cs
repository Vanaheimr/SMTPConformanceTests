using System.Net;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The failure reports a fo= outside its syntax asks for (RFC 7489 §6.3, §6.4). The evaluation
    /// is the server's: DNSVerifier reads the DMARC record of policy.test, and the message from
    /// news@policy.test, unsigned, through 192.0.2.25, which no SPF record names, fails DMARC.
    /// </summary>
    public sealed partial class DmarcReportTests
    {

        #region Setup

        /// <summary>
        /// The server's evaluation of an unsigned message from news@policy.test under the given
        /// DMARC record, published in the reporter's DNS.
        /// </summary>
        private static async Task<DmarcEvaluation> Evaluated(Reporter Reporter, String Record)
        {

            Reporter.Dns.Answer("_dmarc.policy.test", DNSResourceRecordTypes.TXT,
                                new TXT(DNSServiceName.Parse("_dmarc.policy.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), Record));

            var result = await new DNSVerifier(Reporter.Dns, new CapturingLogger()).
                                   VerifyAsync("policy.test", source, "news@policy.test", "mx.policy.test",
                                               EMailMessage.Parse("From: <news@policy.test>\r\n" +
                                                                  "To: <alice@hermod.test>\r\n" +
                                                                  "Subject: failed\r\n" +
                                                                  $"Message-ID: <{Guid.NewGuid():N}@policy.test>\r\n" +
                                                                  "Date: Sun, 06 Dec 2026 10:00:00 +0000\r\n" +
                                                                  "\r\n" +
                                                                  "Hello.\r\n"));

            return result.DmarcDetail ?? throw new AssertionException($"no DMARC evaluation: dmarc={result.Dmarc}");

        }

        /// <summary>
        /// The Auth-Failure of each failure report queued.
        /// </summary>
        private static String[] AuthFailures(IEnumerable<QueuedMail> Queued)

            => [ .. Queued.Select(mail => ReportMail.Part(mail.MessageContent, "message/feedback-report").Text.
                                              Split("\r\n").
                                              FirstOrDefault(line => line.StartsWith("Auth-Failure:", StringComparison.OrdinalIgnoreCase))?
                                              ["Auth-Failure:".Length..].Trim() ?? "") ];

        #endregion


        #region R-19: a fo= outside its syntax

        // RFC 7489 §6.3: "fo:  Failure reporting options (plain-text; OPTIONAL; default is "0")";
        // §6.4: dmarc-fo = "fo" *WSP "=" *WSP ( "0" / "1" / "d" / "s" ) *(*WSP ":" *WSP ( "0" / "1" /
        // "d" / "s" )). §6.3: "Syntax errors in the remainder of the record SHOULD be discarded in
        // favor of default values (if any) or ignored outright" - either way fo=0: a failure report
        // when DMARC fails.

        [TestCase("ds", TestName = "A fo outside its syntax is the default, 0: a DMARC failure is reported (fo=ds)")]
        [TestCase("2",  TestName = "A fo outside its syntax is the default, 0: a DMARC failure is reported (fo=2)")]
        [TestCase("x",  TestName = "A fo outside its syntax is the default, 0: a DMARC failure is reported (fo=x)")]
        [Property("Finding", "R-19")]
        [Description("RFC 7489 §6.4: dmarc-fo is \"0\", \"1\", \"d\" or \"s\", separated by \":\"; §6.3: \"Syntax errors in the remainder of the record SHOULD be discarded in favor of default values (if any) or ignored outright\" - fo's default is \"0\": a message that fails DMARC gets a DMARC failure report")]
        public async Task A_fo_outside_its_syntax_is_the_default(String Fo)
        {

            using var reporter = new Reporter();

            var evaluation = await Evaluated(reporter, $"v=DMARC1; p=none; ruf=mailto:ruf@policy.test; fo={Fo}");

            Assume.That(evaluation.Result, Is.EqualTo(DmarcResult.Fail));

            Assert.That(AuthFailures(await FailureReport(reporter, evaluation)), Is.EqualTo(new[] { "dmarc" }));

        }


        [TestCase("0",   new[] { "dmarc" }, TestName = "A fo is read as RFC 7489 writes it: fo=0, a DMARC failure report")]
        [TestCase("1",   new[] { "dmarc" }, TestName = "A fo is read as RFC 7489 writes it: fo=1, a DMARC failure report")]
        [TestCase("d",   new String[0],     TestName = "A fo is read as RFC 7489 writes it: fo=d, no signature that failed, no report")]
        [TestCase("d:s", new String[0],     TestName = "A fo is read as RFC 7489 writes it: fo=d:s, no signature and no SPF that failed, no report")]
        [Property("Finding", "R-19")]
        [Description("RFC 7489 §6.3 (a guard): fo=0 and fo=1 report a DMARC failure; fo=d a signature that failed, fo=s an SPF that failed - an unsigned message, SPF none, has neither")]
        public async Task A_fo_is_read_as_RFC_7489_writes_it(String Fo, String[] Expected)
        {

            using var reporter = new Reporter();

            var evaluation = await Evaluated(reporter, $"v=DMARC1; p=none; ruf=mailto:ruf@policy.test; fo={Fo}");

            Assume.That(evaluation.Result, Is.EqualTo(DmarcResult.Fail));

            Assert.That(AuthFailures(await FailureReport(reporter, evaluation)), Is.EqualTo(Expected));

        }

        #endregion

    }

}
