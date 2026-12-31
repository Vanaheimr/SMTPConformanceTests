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
    /// A server whose name is an internationalized domain name, configured in U-labels, and what it
    /// writes into messages: the Message-ID it adds to a submission, and the failure report it sends.
    /// What it says in the greeting, in the reply to EHLO and in its trace fields is asked in
    /// <see cref="InternationalizedHostnameTests"/>. RFC 6531 §3.2: without SMTPUTF8 a client "MUST
    /// NOT transmit an internationalized email address and MUST NOT transmit a mail message
    /// containing internationalized mail headers", and "the internationalized domain name in A-label
    /// form ... is not considered to be "internationalized"".
    /// </summary>
    [TestFixture]
    public sealed class InternationalizedHostnameMessageTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { Hostname = "mx.bücher.test", EnableTls = true, EnableDmarcReporting = true };


        #region S-98: the Message-ID the server adds to a submission

        /// <summary>
        /// Submit a message without a Message-ID; the Message-IDs of the message the server queues for relay.
        /// </summary>
        private async Task<(String[] MessageIds, String Explanation)> MessageIdsOfSubmission(String MailParameters)
        {

            var marker = Marker();

            await using var client = await Server.ConnectSignedInAsync();

            var mail = await client.CommandAsync("MAIL FROM:<alice@hermod.test>" + MailParameters);
            var rcpt = await client.CommandAsync("RCPT TO:<bob@remote.example>");

            Assert.That((mail.Code, rcpt.Code), Is.EqualTo((250, 250)), Explain(client));

            var (_, end) = await client.DataAsync("From: <alice@hermod.test>\r\n" +
                                                  "Date: Thu, 26 Nov 2026 10:00:00 +0000\r\n" +
                                                  $"Subject: {marker}\r\n" +
                                                  "\r\n" +
                                                  "body\r\n");

            Assert.That(end?.Code, Is.EqualTo(250), Explain(client));

            var queued = Server.Queue.Queued.Single(queued => queued.MessageContent.Contains(marker, StringComparison.Ordinal));

            return ([ .. Regex.Matches(queued.MessageContent[..queued.MessageContent.IndexOf("\r\n\r\n", StringComparison.Ordinal)], @"^Message-ID:[ \t]*(?<id>[^\r\n]*)", RegexOptions.Multiline | RegexOptions.IgnoreCase).
                              Select(match => match.Groups["id"].Value) ],
                    queued.MessageContent + Explain(client));

        }

        [Test(Description = "RFC 5322 §3.6.4: \"it is RECOMMENDED that the right-hand side contain some domain identifier (either of the host itself or otherwise)\" - the Message-ID the server adds to a message submitted without SMTPUTF8 has the server's name in A-labels, not a name that is none, \"mx.b?cher.test\"")]
        [Property("Finding", "S-98")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Message_ID_the_server_adds_has_its_A_labels()
        {

            var (messageIds, explanation) = await MessageIdsOfSubmission("");

            Assert.That(messageIds, Has.Length.EqualTo(1).And.All.Match(@"^<[!-;=?A-~]+@mx\.xn--bcher-kva\.test>$"), explanation);

        }

        [Test(Description = "RFC 5322 §3.6.4, RFC 6532 §3.3: \"it is RECOMMENDED that the right-hand side contain some domain identifier\" - the Message-ID the server adds to a message submitted with SMTPUTF8 has the server's name, in A-labels or, as such a message may, in U-labels")]
        [Property("Finding", "S-98")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_Message_ID_the_server_adds_in_an_SMTPUTF8_transaction_has_its_name()
        {

            var (messageIds, explanation) = await MessageIdsOfSubmission(" SMTPUTF8");

            Assert.That(messageIds, Has.Length.EqualTo(1).And.All.Match(@"^<[^<>@\s]+@mx\.(xn--bcher-kva|bücher)\.test>$"), explanation);

        }

        #endregion


        #region R-25: the failure report of a server named in U-labels

        [TestCase("MAIL FROM")]
        [TestCase("From")]
        [TestCase("Message-ID")]
        [TestCase("Authentication-Results")]
        [Description("RFC 5322 §2.2: \"A field body may be composed of printable US-ASCII characters\"; RFC 6531 §3.2: an \"internationalized email address\", or a message with \"internationalized mail headers\", goes to no server without SMTPUTF8; RFC 5965 §7.1, of the feedback part: \"\"7bit\" encoding is sufficient and MUST be used\" - the failure report on a message in ASCII names the server by its A-labels")]
        [Property("Finding", "R-25")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_failure_report_names_its_server_in_A_labels(String Where)
        {

            // A domain of its own: the server keeps a budget of failure reports per domain and hour.
            var domain = $"failing-{Guid.NewGuid():N}.test";
            var name   = "_dmarc." + domain;

            Server.Dns.Answer(name, DNSResourceRecordTypes.TXT,
                              new TXT(DNSServiceName.Parse(name), DNSQueryClasses.IN, TimeSpan.FromHours(1), $"v=DMARC1; p=none; ruf=mailto:ruf@{domain}"));

            await using var client = await Server.ConnectAndEhloAsync("mx.client.example");

            Assert.That((await client.CommandAsync($"MAIL FROM:<news@{domain}>")).Code,  Is.EqualTo(250), Explain(client));
            Assert.That((await client.CommandAsync("RCPT TO:<alice@hermod.test>")).Code, Is.EqualTo(250), Explain(client));

            var (_, final) = await client.DataAsync($"From: <news@{domain}>\r\n" +
                                                    "To: <alice@hermod.test>\r\n" +
                                                    "Subject: a message to report\r\n" +
                                                    "Date: Thu, 26 Nov 2026 10:00:00 +0000\r\n" +
                                                    $"Message-ID: <{Guid.NewGuid():N}@{domain}>\r\n" +
                                                    "\r\n" +
                                                    "Hello.\r\n");

            Assert.That(final?.Code, Is.EqualTo(250), Explain(client));

            // Failure reports are queued after the end of data is answered.
            QueuedMail? Report()
                => Server.Queue.Queued.FirstOrDefault(mail => mail.EnvelopeTo.Contains($"ruf@{domain}", StringComparer.OrdinalIgnoreCase));

            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (Report() is null && DateTime.UtcNow < deadline)
                await Task.Delay(50);

            var report = Report();
            Assert.That(report, Is.Not.Null, $"a failure report\n--- server log ---\n{Server.Log}");

            var headers = ReportMail.Headers(report!.MessageContent);
            var named   = Where switch {
                              "MAIL FROM"               => report.EnvelopeFrom.Split('@')[^1],
                              "Authentication-Results"  => Regex.Match(ReportMail.Part(report.MessageContent, "message/feedback-report").Text,
                                                                       @"^Authentication-Results:\s*(?<authserv>[^;\s]+)", RegexOptions.Multiline).Groups["authserv"].Value,
                              _                         => headers[Where].TrimEnd('>').Split('@')[^1]
                          };

            Assert.That(named, Is.EqualTo("mx.xn--bcher-kva.test"), $"MAIL FROM:<{report.EnvelopeFrom}>\n{report.MessageContent}");

        }

        #endregion

    }

}
