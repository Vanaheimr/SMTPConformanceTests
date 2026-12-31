using System.Diagnostics;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The report on its way back: Hermod relays a message, the next hop refuses it, and the report
    /// goes to the server of the reverse-path - which may take less than the message needed. RFC 6533
    /// §4.5 has what becomes of an SMTPUTF8 message where that server has no SMTPUTF8, RFC 6522 §3
    /// what becomes of 8-bit and binary data where it is not "8-bit or binary capable".
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        private const String GoneRecipient = "RCPT TO:<gone@outbound.test>";
        private const String NoSuchUser    = "550 5.1.1 No such user";

        /// <summary>
        /// A report as the server of the reverse-path got it.
        /// </summary>
        private sealed record ReturnedReport(QueuedMail                  Queued,
                                             ScriptedTransaction?        Transaction,
                                             IReadOnlyList<Byte[]>       Lines,
                                             String                      Explanation)
        {

            /// <summary>
            /// The report, with each of its octets as a character.
            /// </summary>
            public String Text
                => String.Concat(Lines.Select(line => Encoding.Latin1.GetString(line) + "\r\n"));

        }

        /// <summary>
        /// Relay a message to a next hop that refuses its recipient, and hand the report to a
        /// QueueProcessor whose next hop is the server of the reverse-path.
        /// </summary>
        private static async Task<ReturnedReport> ReportTo(String[]   ReturnPathServer,
                                                           String     MailFrom,
                                                           String     RcptTo    = GoneRecipient,
                                                           String[]?  Header    = null,
                                                           String[]?  Body      = null,
                                                           String     Reply     = NoSuchUser,
                                                           String     Hostname  = "relay.hermod.test")
        {

            await using var nextHop = NextHopRefusing(Reply);

            var run     = await RelayThroughHermod(nextHop, MailFrom, [ RcptTo ], Body, Header: Header, Hostname: Hostname);
            var report  = run.Reports.SingleOrDefault();

            Assume.That(report, Is.Not.Null, "a report is queued" + run.Explain(nextHop));

            var script = new SmtpServerScript { Extensions = ReturnPathServer };
            await using var server = ScriptedSmtpServer.Start(script);

            var queue     = new CapturingMailQueue();
            var logger    = new CapturingLogger();
            var bounces   = new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger);
            var processor = new QueueProcessor(queue, ClientFor(server), bounces, new QueueProcessorConfig { DomainCooldownSeconds = 0 }, logger);

            await processor.StartAsync();
            await queue.EnqueueAsync(report!);

            var deadline = Stopwatch.StartNew();
            while (deadline.Elapsed < TimeSpan.FromSeconds(10) &&
                   report!.Status is QueueItemStatus.Pending or QueueItemStatus.Processing)
                await Task.Delay(50);

            await processor.StopAsync();
            await processor.DisposeAsync();
            await server.WhenIdleAsync();

            var transaction = script.Transactions.SingleOrDefault();

            return new ReturnedReport(report!,
                                      transaction,
                                      transaction is null ? [] : [.. SubmissionClientTests.ArrivedLines(transaction)],
                                      $"\n--- the report ({report!.Status}, {report.LastError}) ---\n{report.MessageContent}" +
                                      $"\n--- server of the reverse-path (server side) ---\n{server.Transcript}");

        }

        private static String TransferEncoding(String Part)
            => Regex.Match(Part[..HeaderEnd(Part)], @"^Content-Transfer-Encoding:\s*([^\s;]+)", RegexOptions.Multiline | RegexOptions.IgnoreCase).
                     Groups[1].Value.ToLowerInvariant() is { Length: > 0 } encoding
                   ? encoding
                   : "7bit";

        private static Int32 HeaderEnd(String Part)
            => Part.IndexOf("\r\n\r\n", StringComparison.Ordinal);

        /// <summary>
        /// What a part has in it, decoded (RFC 2045 §6.7, §6.8), as the UTF-8 text it is.
        /// </summary>
        private static String Decoded(String Part)
        {

            var content = Part[(HeaderEnd(Part) + 4)..];

            return Encoding.UTF8.GetString(
                       TransferEncoding(Part) switch {
                           "base64"            => Convert.FromBase64String(Regex.Replace(content, @"\s", "")),
                           "quoted-printable"  => Encoding.Latin1.GetBytes(
                                                      Regex.Replace(Regex.Replace(content, @"=[ \t]*\r\n", ""),
                                                                    "=([0-9A-F]{2})",
                                                                    match => ((Char) Byte.Parse(match.Groups[1].Value, NumberStyles.HexNumber, CultureInfo.InvariantCulture)).ToString())),
                           _                   => Encoding.Latin1.GetBytes(content)
                       });

        }

        #endregion


        #region D-22: an SMTPUTF8 message returned to a server without SMTPUTF8

        private static readonly (String Name, String Ret, String[] Header, String[] Body, String Utf8)[] ReturnedInternationalizedMessages = [

            ("UTF-8 in its header",
             "",           [ "Comments: Schöne Grüße" ], [ "hello" ],
             "Comments: Schöne Grüße"),

            ("UTF-8 in its header and RET=HDRS",
             " RET=HDRS",  [ "Comments: Schöne Grüße" ], [ "hello" ],
             "Comments: Schöne Grüße"),

            ("UTF-8 in the header of a part",
             "",           SubmissionClientTests.MultipartWith(SubmissionClientTests.Utf8PartHeaders[0].PartHeader, "Exercise 1", false).Header,
                           SubmissionClientTests.MultipartWith(SubmissionClientTests.Utf8PartHeaders[0].PartHeader, "Exercise 1", false).Body,
             "filename=\"Übung.txt\"")

        ];

        public static IEnumerable<TestCaseData> InternationalizedMessagesReturned()

            => ReturnedInternationalizedMessages.SelectMany(message => new[] {

                   new TestCaseData(message.Ret, message.Header, message.Body, message.Utf8, false).
                       SetName    ($"A message with {message.Name} goes back encoded to a server without SMTPUTF8").
                       SetProperty("Finding", "D-22"),

                   new TestCaseData(message.Ret, message.Header, message.Body, message.Utf8, true).
                       SetName    ($"A message with {message.Name} goes back to a server with SMTPUTF8 (a guard)").
                       SetProperty("Finding", "D-22")

               });

        [TestCaseSource(nameof(InternationalizedMessagesReturned))]
        [Description("RFC 6533 §4.5: \"If the return-path SMTP server does not support SMTPUTF8, then the undeliverable body part and headers MUST be encoded using a 7-bit Content-Transfer-Encoding such as \"base64\" or \"quoted-printable\"\"; \"Otherwise, \"8bit\" Content-Transfer-Encoding can be used\"")]
        public async Task A_returned_SMTPUTF8_message_is_encoded_for_a_server_without_SMTPUTF8(String Ret, String[] Header, String[] Body, String Utf8, Boolean ServerOffersIt)
        {

            var report = await ReportTo(ServerOffersIt ? NextHopWithSmtpUtf8 : NextHopWithoutSmtpUtf8,
                                        "MAIL FROM:<app@client.example> BODY=8BITMIME SMTPUTF8" + Ret,
                                        Header: Header,
                                        Body:   Body);

            Assert.That(report.Queued.Status, Is.EqualTo(QueueItemStatus.Delivered), report.Explanation);

            var returned = ReportParts(report.Text).Last();

            Assert.Multiple(() => {

                if (!ServerOffersIt)
                    Assert.That(IsAscii(returned.Part), Is.True, $"a {returned.ContentType} in \"{TransferEncoding(returned.Part)}\" with UTF-8 in it" + report.Explanation);

                if (returned.ContentType.StartsWith("message/global"))
                    Assert.That(Decoded(returned.Part), Does.Contain(Utf8), "what was returned is what was sent" + report.Explanation);

            });

        }

        #endregion

        #region D-23: a report to a server without 8BITMIME, without BINARYMIME

        private static readonly String[] ServerWithout8BitMime = [ "PIPELINING", "SIZE 10485760", "ENHANCEDSTATUSCODES", "DSN" ];

        public static IEnumerable<TestCaseData> ReportsToServersThatTakeLess()
        {

            TestCaseData Case(String name, String[] server, String mailParameters, String rcptTo, String[] header, String[] body, String reply, String status = "5.1.1")

                => new TestCaseData(server, "MAIL FROM:<app@client.example>" + mailParameters, rcptTo, header, body, reply, status).
                       SetName    (name).
                       SetProperty("Finding", "D-23");

            String[] utf8Text = [ "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: 8bit" ];

            yield return Case("The report on a message with 8-bit text reaches a server without 8BITMIME",
                              ServerWithout8BitMime,  " BODY=8BITMIME",           GoneRecipient,                   utf8Text,                     [ "Schöne Grüße" ],         NoSuchUser);

            yield return Case("The report on a message with UTF-8 in its header reaches a server without 8BITMIME",
                              ServerWithout8BitMime,  " BODY=8BITMIME SMTPUTF8",  GoneRecipient,                   [ "Comments: Schöne Grüße" ], [ "hello" ],                NoSuchUser);

            yield return Case("The report on a recipient in UTF-8 reaches a server without 8BITMIME",
                              ServerWithout8BitMime,  " SMTPUTF8",                "RCPT TO:<jörg@outbound.test>",  [],                           [ "hello" ],                NoSuchUser);

            yield return Case("The report on a reply in UTF-8 reaches a server without 8BITMIME",
                              ServerWithout8BitMime,  "",                         GoneRecipient,                   [],                           [ "hello" ],                "550 5.1.1 Empfänger gelöscht");

            // This one is not refused by the next hop, which offers no BINARYMIME either: it does not get
            // the message in the first place (RFC 3030 §3), and the status says so (RFC 3463 X.6.3).
            yield return Case("The report on a message with a line of 1200 octets reaches a server without BINARYMIME",
                              NextHopWithSmtpUtf8,    "",                         GoneRecipient,                   [],                           [ new String('x', 1200) ],  NoSuchUser, "5.6.3");

            yield return Case("The report on a message in US-ASCII reaches a server without 8BITMIME (a guard)",
                              ServerWithout8BitMime,  "",                         GoneRecipient,                   [],                           [ "hello" ],                NoSuchUser);

            yield return Case("The report on a message with 8-bit text and RET=HDRS reaches a server without 8BITMIME (a guard)",
                              ServerWithout8BitMime,  " BODY=8BITMIME RET=HDRS",  GoneRecipient,                   utf8Text,                     [ "Schöne Grüße" ],         NoSuchUser);

        }

        [TestCaseSource(nameof(ReportsToServersThatTakeLess))]
        [Description("RFC 5321 §6.1: after a delivery failure the server \"MUST formulate and mail a notification message\"; RFC 6522 §3: where the return path is not \"8-bit or binary capable\" the message \"MAY be re-encoded into a legal 7-bit MIME message or the text/rfc822-headers media type MAY be used\"; RFC 6152 §3: no content with characters outside of US-ASCII to a server without 8BITMIME")]
        public async Task A_report_reaches_a_server_that_takes_less_than_the_message_needed(String[] ReturnPathServer, String MailFrom, String RcptTo, String[] Header, String[] Body, String Reply, String Status)
        {

            var report = await ReportTo(ReturnPathServer, MailFrom, RcptTo, Header, Body, Reply);

            Assert.That(report.Queued.Status, Is.EqualTo(QueueItemStatus.Delivered), "the sender learns of the failure" + report.Explanation);

            var parts  = ReportParts(report.Text);
            var status = parts.SingleOrDefault(part => part.ContentType is "message/delivery-status" or "message/global-delivery-status");

            Assert.That(status.Part, Is.Not.Null, "a part for programs" + report.Explanation);

            Assert.Multiple(() => {

                if (!ReturnPathServer.Contains("8BITMIME"))
                    Assert.That(IsAscii(report.Text), Is.True, "no 8-bit content to a server without 8BITMIME" + report.Explanation);

                Assert.That(report.Lines.Max(line => line.Length), Is.LessThanOrEqualTo(998), "no binary data to a server without BINARYMIME" + report.Explanation);

                Assert.That(Decoded(status.Part), Does.Contain("Action: failed").And.Contain($"Status: {Status}").And.Contain(RcptTo[9..^1]), report.Explanation);

                // RFC 2046 §5.2.1, RFC 3464 §2.1: these two take no base64 and no quoted-printable.
                Assert.That(parts.Where(part => part.ContentType is "message/rfc822" or "message/delivery-status").
                                  Select(part => TransferEncoding(part.Part)),
                            Is.All.AnyOf("7bit", "8bit", "binary"), report.Explanation);

            });

        }


        [Test(Description = "RFC 6152 §3, RFC 2046 §5.2.1: a server with 8BITMIME gets the returned message with its 8-bit text as it was, as message/rfc822 - nothing is encoded that need not be: a guard")]
        [Property("Finding", "D-23")]
        public async Task An_8_bit_message_is_returned_as_it_was_to_a_server_with_8BITMIME()
        {

            var report = await ReportTo(NextHopWithoutSmtpUtf8,
                                        "MAIL FROM:<app@client.example> BODY=8BITMIME",
                                        Header: [ "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: 8bit" ],
                                        Body:   [ "Schöne Grüße" ]);

            Assert.That(report.Queued.Status, Is.EqualTo(QueueItemStatus.Delivered), report.Explanation);

            var returned = ReportParts(report.Text).Last();

            Assert.Multiple(() => {
                Assert.That(returned.ContentType,              Is.EqualTo("message/rfc822"),          report.Explanation);
                Assert.That(Decoded(returned.Part),            Does.Contain("\r\nSchöne Grüße"),      report.Explanation);
                Assert.That(report.Transaction!.MailFromLine,  Does.Contain(" BODY=8BITMIME"),        report.Explanation);
            });

        }

        #endregion

    }

}
