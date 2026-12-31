using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    public sealed partial class DmarcReportTests
    {

        #region R-25: the aggregate report of a server named in U-labels

        /// <summary>
        /// Where an aggregate report names the server that sends it.
        /// </summary>
        private static String ReceiverIn(QueuedMail Report, String Where)
        {

            var headers = ReportMail.Headers(Report.MessageContent);

            return Where switch {
                       "MAIL FROM"  => Report.EnvelopeFrom.Split('@')[^1],
                       "filename"   => Regex.Match(ReportMail.Part(Report.MessageContent, "application/gzip").Headers["Content-Disposition"], "filename=\"(?<receiver>[^!\"]*)!").Groups["receiver"].Value,
                       "Subject"    => Regex.Match(headers["Subject"], @"Submitter:\s+(?<receiver>\S+)").Groups["receiver"].Value,
                       _            => headers[Where].TrimEnd('>').Split('@')[^1]
                   };

        }

        [TestCase("MAIL FROM",  "mx.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("From",       "mx.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("Subject",    "mx.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID", "mx.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("filename",   "mx.bücher.test",        Category = TestCategories.KnownIssue)]
        [TestCase("MAIL FROM",  "mx.xn--bcher-kva.test")]
        [TestCase("From",       "mx.xn--bcher-kva.test")]
        [TestCase("Subject",    "mx.xn--bcher-kva.test")]
        [TestCase("Message-ID", "mx.xn--bcher-kva.test")]
        [TestCase("filename",   "mx.xn--bcher-kva.test")]
        [Description("RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters\"; RFC 7489 §7.2.1.1: the submitter of the Subject is a domain-name \"from RFC 6376\", the receiver of the filename a domain \"imported from [MAIL]\"; RFC 6531 §3.2: an \"internationalized email address\", or a message with \"internationalized mail headers\", goes to no server without SMTPUTF8 - the server names itself by its A-labels, and every destination can have the report. The options are what the server sets from its Hostname (SMTPServer)")]
        [Property("Finding", "R-25")]
        public async Task An_aggregate_report_names_its_server_in_A_labels(String Where, String Hostname)
        {

            using var reporter = new Reporter(Hostname: Hostname);

            var report = (await reporter.Aggregate(Evaluation())).Single();

            Assert.That(ReceiverIn(report, Where), Is.EqualTo("mx.xn--bcher-kva.test"), $"MAIL FROM:<{report.EnvelopeFrom}>\n{report.MessageContent}");

        }

        #endregion

    }

}
