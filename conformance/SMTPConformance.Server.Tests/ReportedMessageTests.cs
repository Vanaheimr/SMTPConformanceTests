using System.Text;
using System.Text.RegularExpressions;
using System.Xml.Linq;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// What the reported message writes into the report on it. The aggregate report and the
    /// failure report (RFC 7489 §7.2, §7.3) are made of values anybody may choose - the d= and s=
    /// of a DKIM signature that need not hold, the header section - and are an XML document and a
    /// MIME message for all that. Driven over the wire: the server, set to send DMARC reports,
    /// takes the message; its failure report is the one it queues, its aggregate report the one the
    /// reporter makes of the evaluation the server hands to it and to the storage.
    /// </summary>
    [TestFixture]
    public sealed class ReportedMessageTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableDmarcReporting = true };


        #region Setup

        /// <summary>
        /// A domain of its own for one test, whose DMARC policy asks for reports to rua@ and ruf@
        /// the domain. It has no SPF record: DMARC fails on every message from it.
        /// </summary>
        private String PolicyDomain(String Prefix, String Fo = "0")
        {

            var domain = $"{Prefix}-{Guid.NewGuid():N}.test";
            var name   = "_dmarc." + domain;

            Server.Dns.Answer(name, DNSResourceRecordTypes.TXT, new TXT(DNSServiceName.Parse(name), DNSQueryClasses.IN, TimeSpan.FromHours(1),
                                                                        $"v=DMARC1; p=none; fo={Fo}; rua=mailto:rua@{domain}; ruf=mailto:ruf@{domain}"));

            return domain;

        }

        /// <summary>
        /// A DKIM-Signature of the d= and s= given, that no key was ever made for.
        /// </summary>
        private static String Signature(String Domain, String Selector)

            => $"DKIM-Signature: v=1; a=rsa-sha256; c=relaxed/relaxed; d={Domain}; s={Selector};\r\n" +
               "\th=from:subject; bh=47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=; b=bm9uZQ==\r\n";

        /// <summary>
        /// Delivers a message from news@ the domain to alice@hermod.test, as the octets it is, with
        /// the header fields given on top - and gives back what the storage got.
        /// </summary>
        private async Task<StoredMessage> Deliver(String Domain, Byte[]? Fields = null)
        {

            var marker  = Marker();

            Byte[] message = [ .. Fields ?? [],
                               .. Encoding.ASCII.GetBytes($"From: <news@{Domain}>\r\n" +
                                                          "To: <alice@hermod.test>\r\n" +
                                                          "Date: Thu, 26 Nov 2026 10:00:00 +0000\r\n" +
                                                          $"Message-ID: <{marker}@{Domain}>\r\n" +
                                                          "\r\n" +
                                                          "Hello.\r\n" +
                                                          ".\r\n") ];

            await using var client = await Server.ConnectAndEhloAsync("mx.client.example");

            Assert.That((await client.CommandAsync($"MAIL FROM:<news@{Domain}> BODY=8BITMIME")).Code,  Is.EqualTo(250), Explain(client));
            Assert.That((await client.CommandAsync("RCPT TO:<alice@hermod.test>")).Code,               Is.EqualTo(250), Explain(client));
            Assert.That((await client.CommandAsync("DATA")).Code,                                      Is.EqualTo(354), Explain(client));

            await client.WriteRawAsync(message);

            Assert.That((await client.ReadReplyAsync()).Code,                                          Is.EqualTo(250), Explain(client));

            var stored = await Server.Storage.WaitForAsync(stored => stored.Raw.Contains(marker, StringComparison.Ordinal));

            Assert.That(stored, Is.Not.Null, Explain(client));

            return stored!;

        }

        /// <summary>
        /// The aggregate reports on the messages stored: the evaluation of each, as the server made
        /// it, recorded by a reporter of the suite's own, whose reporting period then ends.
        /// </summary>
        private async Task<(IReadOnlyList<XDocument> Reports, String Log)> AggregateReports(params StoredMessage[] Messages)
        {

            var directory = Directory.CreateTempSubdirectory("dmarc-reported-").FullName;

            try
            {

                var log       = new CapturingLogger();
                var queue     = new CapturingMailQueue();
                var service   = new DmarcReportService(new DmarcAggregator(Path.Combine(directory, "state.json"), log),
                                                       queue,
                                                       new DNSVerifier(Server.Dns, log),
                                                       new DmarcReportingOptions("Hermod conformance", "DMARC Reports <dmarc-reports@mx.hermod.test>",
                                                                                 "dmarc-reports@mx.hermod.test", "mx.hermod.test", TimeSpan.FromDays(1), EnableForensic: false),
                                                       log);

                foreach (var message in Messages)
                {
                    var evaluation = message.Message.Verification?.DmarcDetail;
                    Assert.That(evaluation, Is.Not.Null, $"DMARC was evaluated\n--- server log ---\n{Server.Log}");
                    service.RecordInbound(evaluation!, System.Net.IPAddress.Parse("192.0.2.25"));
                }

                await service.GenerateAndSendAggregatesAsync(CancellationToken.None);

                return ([ .. queue.Queued.Select(mail => XDocument.Parse(ReportMail.Part(mail.MessageContent, "application/gzip").Gunzipped())) ],
                        log.ToString() ?? "");

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        /// <summary>
        /// The one failure report queued to ruf@ the domain, as the octets it is relayed as - waited
        /// for, as failure reports are queued after the end of data is answered.
        /// </summary>
        private async Task<Byte[]> FailureReportTo(String Domain)
        {

            IReadOnlyList<QueuedMail> Reports()
                => [ .. Server.Queue.Queued.Where(mail => mail.EnvelopeTo.Contains($"ruf@{Domain}", StringComparer.OrdinalIgnoreCase)) ];

            var deadline = DateTime.UtcNow.AddSeconds(15);
            while (Reports().Count == 0 && DateTime.UtcNow < deadline)
                await Task.Delay(50);

            var reports = Reports();
            Assert.That(reports, Has.Count.EqualTo(1), $"one failure report\n--- server log ---\n{Server.Log}");

            return reports[0].MessageOctets ?? Encoding.UTF8.GetBytes(reports[0].MessageContent);

        }

        /// <summary>
        /// The part of the media type as it is in the report, its transfer encoding not undone.
        /// </summary>
        private static (String Encoding, String Text) EncodedPart(Byte[] Report, String MediaType)
        {

            var text      = Encoding.Latin1.GetString(Report);
            var boundary  = ReportMail.Parameter(ReportMail.Headers(text)["Content-Type"], "boundary");
            var part      = text.Split("--" + boundary).Single(part => part.StartsWith("\r\nContent-Type: " + MediaType, StringComparison.OrdinalIgnoreCase))[2..];

            // RFC 2045 §6.1: ""Content-Transfer-Encoding: 7BIT" is assumed if the
            // Content-Transfer-Encoding header field is not present."
            return (ReportMail.Headers(part).GetValueOrDefault("Content-Transfer-Encoding")?.ToLowerInvariant() ?? "7bit",
                    part[(part.IndexOf("\r\n\r\n", StringComparison.Ordinal) + 4)..]);

        }

        private static Boolean Is8Bit(String Text)
            => Text.Any(c => c > '\x7F');

        #endregion


        #region R-21: a character XML has no place for takes the whole aggregate report with it

        // RFC 7489 §7.2.1: "An attempt MUST be made to deliver an aggregate report to every remaining
        // URI, up to the Receiver's limits on supported URIs." §7.2.1.1: "The aggregate data MUST be
        // an XML file". XML 1.0 §2.2 has no place in a document for most control characters, nor for
        // U+FFFE and U+FFFF, not as a character reference either - and nothing keeps one out of the
        // d= or s= of a signature somebody writes who has no key: a message in the name of the
        // domain, of anybody's making, among a day's messages.

        public static IEnumerable<TestCaseData> CharactersXmlHasNoPlaceFor()
        {

            TestCaseData Case(String Name, String Domain, String Selector)
                => new TestCaseData(Domain, Selector).SetName($"A signature XML has no place for does not take the aggregate report with it: {Name}")
                                                     .SetCategory(TestCategories.KnownIssue)
                                                     .SetProperty("Finding", "R-21");

            yield return Case("U+0001 in the d=",  "a\u0001b.example",  "s1");
            yield return Case("U+0001 in the s=",  "signer.example",    "s\u00011");
            yield return Case("ESC in the s=",     "signer.example",    "s\u001B1");
            yield return Case("U+FFFF in the s=",  "signer.example",    "s\uFFFF1");

        }

        [TestCaseSource(nameof(CharactersXmlHasNoPlaceFor))]
        [Description("RFC 7489 §7.2.1: \"An attempt MUST be made to deliver an aggregate report to every remaining URI\" - of two messages from the domain, one has a DKIM signature whose d= or s= has a character no XML document has: there is an aggregate report, and both messages are counted in it")]
        public async Task A_signature_XML_has_no_place_for_does_not_take_the_aggregate_report_with_it(String SignatureDomain, String Selector)
        {

            var domain          = PolicyDomain("xml");
            var ordinary        = await Deliver(domain);
            var signed          = await Deliver(domain, Encoding.UTF8.GetBytes(Signature(SignatureDomain, Selector)));

            var (reports, log)  = await AggregateReports(ordinary, signed);

            Assert.That(reports, Has.Count.EqualTo(1), $"one aggregate report on two messages\n--- reporter log ---\n{log}");
            Assert.That(reports[0].Descendants("count").Sum(count => Int32.Parse(count.Value)), Is.EqualTo(2), reports[0].ToString());

        }


        [TestCase("signer.example",      "s1",       TestName = "A signature whose d= and s= XML has a place for is in the aggregate report: letters and digits")]
        [TestCase("signer.example",      "a<b>&\"c", TestName = "A signature whose d= and s= XML has a place for is in the aggregate report: the characters of its markup")]
        [TestCase("b\u00FCcher.example", "s1",       TestName = "A signature whose d= and s= XML has a place for is in the aggregate report: a U-label")]
        [Description("RFC 7489 §7.2 (a guard): the report SHOULD include \"The identifier evaluated by DKIM and the DKIM result, if any\" - a signature that fails, whose d= and s= XML has a place for, is in the report on it, its s= as it was")]
        [Property("Finding", "R-21")]
        public async Task A_signature_XML_has_a_place_for_is_in_the_aggregate_report(String SignatureDomain, String Selector)
        {

            var domain          = PolicyDomain("xmlok");
            var signed          = await Deliver(domain, Encoding.UTF8.GetBytes(Signature(SignatureDomain, Selector)));

            var (reports, log)  = await AggregateReports(signed);

            Assert.That(reports, Has.Count.EqualTo(1), log);
            Assert.That(reports[0].Descendants("selector").Select(selector => selector.Value), Is.EqualTo(new[] { Selector }), reports[0].ToString());

        }

        #endregion

        #region R-22: 8-bit data in a part of the failure report that says it is 7-bit

        // RFC 2045 §6.2: "Labelling unencoded data containing 8bit characters as "7bit" is not
        // allowed" - and §6.1: a part without a Content-Transfer-Encoding is labelled so. RFC 6522
        // §4 for text/rfc822-headers: "if the headers are broken or extended and require encoding to
        // make them legal 7-bit content, they MAY be encoded with quoted-printable". RFC 5965
        // §7.1 for message/feedback-report: ""7bit" encoding is sufficient and MUST be used".

        [Test(Description = "RFC 2045 §6.2: \"Labelling unencoded data containing 8bit characters as \"7bit\" is not allowed\" - §6.1: 7BIT \"is assumed if the Content-Transfer-Encoding header field is not present\". The header of the reported message has a Subject in UTF-8: the text/rfc822-headers part is encoded, or says 8bit")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "R-22")]
        public async Task The_header_in_a_failure_report_is_not_8_bit_data_labelled_7bit()
        {

            var domain = PolicyDomain("eightbit");

            await Deliver(domain, Encoding.UTF8.GetBytes("Subject: Gr\u00FC\u00DFe\r\n"));

            var (encoding, text) = EncodedPart(await FailureReportTo(domain), "text/rfc822-headers");

            Assert.That(encoding is not "7bit" || !Is8Bit(text), Is.True, $"Content-Transfer-Encoding: {encoding}\n{text}");

        }


        [Test(Description = "RFC 5965 §7.1, of message/feedback-report: \"\"7bit\" encoding is sufficient and MUST be used\" - the DKIM signature that failed has U-labels in its d= (RFC 8616 §5), and DKIM-Domain and DKIM-Identity name it (RFC 6591 §3.2.3)")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "R-22")]
        public async Task The_feedback_part_of_a_failure_report_is_7_bit()
        {

            var domain = PolicyDomain("feedback", Fo: "d");

            await Deliver(domain, Encoding.UTF8.GetBytes(Signature("b\u00FCcher.example", "s1")));

            var (encoding, text) = EncodedPart(await FailureReportTo(domain), "message/feedback-report");

            Assert.That(text, Does.Contain("DKIM-Domain:"));

            Assert.Multiple(() => {
                Assert.That(encoding,      Is.EqualTo("7bit"));
                Assert.That(Is8Bit(text),  Is.False, text);
            });

        }


        [Test(Description = "RFC 2045 §6.1 (a guard): a header in US-ASCII is 7-bit data, and is in the report as it was")]
        [Property("Finding", "R-22")]
        public async Task A_7_bit_header_is_in_the_failure_report_as_it_was()
        {

            var domain = PolicyDomain("sevenbit");

            await Deliver(domain, Encoding.ASCII.GetBytes("Subject: Greetings\r\n"));

            var report = await FailureReportTo(domain);

            Assert.Multiple(() => {
                Assert.That(report.Any(octet => octet > 127),                                          Is.False);
                Assert.That(ReportMail.Part(report, "text/rfc822-headers").Content.AsSpan().IndexOf("Subject: Greetings\r\n"u8), Is.Not.Negative);
            });

        }

        #endregion

        #region R-23: a line of more than 998 octets in the failure report

        // RFC 5322 §2.1.1: "Each line of characters MUST be no more than 998 characters". The server
        // takes a longer one; the report on it is a message of the server's own.

        [Test(Description = "RFC 5322 §2.1.1: \"Each line of characters MUST be no more than 998 characters\" - the reported message has a header line of 1210: no line of the failure report has more than 998")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "R-23")]
        public async Task A_failure_report_has_no_line_of_more_than_998_octets()
        {

            var domain = PolicyDomain("longline");

            await Deliver(domain, Encoding.ASCII.GetBytes($"X-Padding: {new String('x', 1199)}\r\n"));

            var longest = Encoding.Latin1.GetString(await FailureReportTo(domain)).Split("\r\n").Max(line => line.Length);

            Assert.That(longest, Is.LessThanOrEqualTo(998));

        }


        [Test(Description = "RFC 5322 §2.1.1 (a guard): a header line of 998 octets is one the report may have, and it is there as it was")]
        [Property("Finding", "R-23")]
        public async Task A_header_line_of_998_octets_is_in_the_failure_report_as_it_was()
        {

            var domain = PolicyDomain("fullline");
            var line   = $"X-Padding: {new String('x', 987)}\r\n";

            await Deliver(domain, Encoding.ASCII.GetBytes(line));

            var report = await FailureReportTo(domain);

            Assert.Multiple(() => {
                Assert.That(Encoding.Latin1.GetString(report).Split("\r\n").Max(l => l.Length),  Is.LessThanOrEqualTo(998));
                Assert.That(ReportMail.Part(report, "text/rfc822-headers").Content.AsSpan().IndexOf(Encoding.ASCII.GetBytes(line)), Is.Not.Negative);
            });

        }

        #endregion

        #region R-24: the header in the failure report is not the header of the message

        // RFC 6591 §3.1: "The third MIME part of the message ... contains a copy of the entire header
        // block from the original message."

        [Test(Description = "RFC 6591 §3.1: the third part \"contains a copy of the entire header block from the original message\" - its Subject is in ISO 8859-1, and has the same octets in the report")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "R-24")]
        public async Task The_header_in_a_failure_report_has_the_octets_of_the_message()
        {

            var domain  = PolicyDomain("latin");
            var subject = Encoding.Latin1.GetBytes("Subject: Gr\u00FC\u00DFe\r\n");

            await Deliver(domain, subject);

            var part = ReportMail.Part(await FailureReportTo(domain), "text/rfc822-headers");

            Assert.That(part.Content.AsSpan().IndexOf(subject), Is.Not.Negative, Convert.ToHexString(part.Content.AsSpan(0, Math.Min(40, part.Content.Length))));

        }


        [Test(Description = "RFC 6591 §3.1 (a guard): the third part \"contains a copy of the entire header block from the original message\" - a Subject in UTF-8 has the same octets in the report")]
        [Property("Finding", "R-24")]
        public async Task A_UTF_8_header_in_a_failure_report_has_the_octets_of_the_message()
        {

            var domain  = PolicyDomain("utf");
            var subject = Encoding.UTF8.GetBytes("Subject: Gr\u00FC\u00DFe\r\n");

            await Deliver(domain, subject);

            var part = ReportMail.Part(await FailureReportTo(domain), "text/rfc822-headers");

            Assert.That(part.Content.AsSpan().IndexOf(subject), Is.Not.Negative, Convert.ToHexString(part.Content.AsSpan(0, Math.Min(40, part.Content.Length))));

        }

        #endregion

    }

}
