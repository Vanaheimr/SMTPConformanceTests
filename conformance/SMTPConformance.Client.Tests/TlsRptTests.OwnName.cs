using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class TlsRptTests
    {

        #region T-19: the name of the sending MTA, configured in U-labels

        /// <summary>
        /// Where a report names the MTA that sends it.
        /// </summary>
        private static String SenderIn(QueuedMail Report, String Where)
        {

            var headers = ReportMail.Headers(Report.MessageContent);

            return Where switch {
                       "filename"  => Regex.Match(ReportMail.Part(Report.MessageContent, "application/tlsrpt+gzip").Headers["Content-Disposition"], "filename=\"(?<sender>[^!\"]*)!").Groups["sender"].Value,
                       "Subject"   => Regex.Match(headers["Subject"], @"Submitter:\s+(?<sender>\S+)").Groups["sender"].Value,
                       _           => headers[Where].TrimEnd('>').Split('@')[^1]
                   };

        }

        [TestCase("filename",             "relais.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("TLS-Report-Submitter", "relais.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("Subject",              "relais.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID",           "relais.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("filename",             "relais.xn--bcher-kva.test")]
        [TestCase("TLS-Report-Submitter", "relais.xn--bcher-kva.test")]
        [TestCase("Subject",              "relais.xn--bcher-kva.test")]
        [TestCase("Message-ID",           "relais.xn--bcher-kva.test")]
        [Description("RFC 8460 §5.1, of the sender in the filename: \"In the case of Internationalized Domain Names [RFC5891], the domain MUST consist of the Punycode-encoded A-labels [RFC3492] and not the U-labels\"; §5.3: the submitter of the Subject is a domain-name \"per [RFC6376]\"; RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters\" - a field in U-labels makes a message of the report that only a server with SMTPUTF8 may get (RFC 6531 §3.2)")]
        [Property("Finding", "T-19")]
        public async Task A_report_names_its_sender_in_A_labels(String Where, String ReportingDomain)
        {

            using var reporter = new Reporter(ReportingDomain: ReportingDomain);
            reporter.Publish("policy.test", "v=TLSRPTv1; rua=mailto:tlsrpt@policy.test");

            var report = (await reporter.Report()).Single();

            Assert.That(SenderIn(report, Where), Is.EqualTo("relais.xn--bcher-kva.test"), report.MessageContent);

        }

        #endregion

    }

}
