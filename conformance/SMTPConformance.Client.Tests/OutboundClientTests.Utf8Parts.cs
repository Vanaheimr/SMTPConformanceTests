using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// An internationalized message whose own header is US-ASCII, relayed and returned: a client gave
    /// it to Hermod with SMTPUTF8, for UTF-8 in the header fields of a body part (RFC 6532 §3.7). The
    /// same messages as <see cref="SubmissionClientTests"/> has for the submission client.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        private static readonly String[] NextHopWithoutSmtpUtf8 = [ "PIPELINING", "SIZE 10485760", "8BITMIME", "ENHANCEDSTATUSCODES", "DSN" ];
        private static readonly String[] NextHopWithSmtpUtf8    = [ .. NextHopWithoutSmtpUtf8, "SMTPUTF8" ];

        private static Task<RelayRun> RelayMultipart(ScriptedSmtpServer NextHop, String[] PartHeader, String PartText, Boolean Nested, Boolean SmtpUtf8)
        {

            var (header, body) = SubmissionClientTests.MultipartWith(PartHeader, PartText, Nested);

            return RelayThroughHermod(NextHop,
                                      "MAIL FROM:<app@client.example> BODY=8BITMIME" + (SmtpUtf8 ? " SMTPUTF8" : ""),
                                      [ "RCPT TO:<you@outbound.test>" ],
                                      body,
                                      Header: header);

        }

        #endregion


        #region O-40: UTF-8 in the header fields of the body parts only

        public static IEnumerable<TestCaseData> RelayedMessagesWithUtf8InPartHeaders()

            => SubmissionClientTests.Utf8PartHeaders.SelectMany(part => new[] {

                   new TestCaseData(part.PartHeader, part.Nested, false).
                       SetName    ($"UTF-8 in {part.Name}: a next hop without SMTPUTF8 does not get the message").
                       SetProperty("Finding", "O-40"),

                   new TestCaseData(part.PartHeader, part.Nested, true).
                       SetName    ($"UTF-8 in {part.Name}: the message goes with SMTPUTF8 to a next hop that offers it").
                       SetProperty("Finding", "O-40")

               });

        [TestCaseSource(nameof(RelayedMessagesWithUtf8InPartHeaders))]
        [Description("RFC 6532 §3.7: a message is an internationalized one if \"it contains 8-bit UTF-8 values in the header fields of body parts\"; RFC 6531 §3.6: the SMTPUTF8 the client gave \"asserts that a message is an internationalized message\", §3.5: a client \"MUST NOT send an internationalized message to an SMTP server that does not support SMTPUTF8\", §3.4: it \"MUST supply the SMTPUTF8 parameter with the MAIL command\"")]
        public async Task UTF_8_in_the_header_of_a_part_is_relayed_with_SMTPUTF8_only(String[] PartHeader, Boolean Nested, Boolean NextHopOffersIt)
        {

            var script = new SmtpServerScript { Extensions = NextHopOffersIt ? NextHopWithSmtpUtf8 : NextHopWithoutSmtpUtf8 };
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayMultipart(nextHop, PartHeader, "Exercise 1", Nested, SmtpUtf8: true);

            Assert.Multiple(() => {

                if (NextHopOffersIt)
                {
                    Assert.That(run.Relayed.Status,                              Is.EqualTo(QueueItemStatus.Delivered), run.Explain(nextHop));
                    Assert.That(script.Transactions.SingleOrDefault()?.MailFromLine, Does.Contain(" SMTPUTF8"),         run.Explain(nextHop));
                }

                else
                {
                    Assert.That(SubmissionClientTests.Utf8LinesArrived(script),  Is.Empty,                                "no header field with UTF-8 in it" + run.Explain(nextHop));
                    Assert.That(run.Relayed.Status,                              Is.Not.EqualTo(QueueItemStatus.Deferred), "no later attempt helps"           + run.Explain(nextHop));
                }

            });

        }


        [Test(Description = "RFC 6531 §3.4: a message that does not need SMTPUTF8 \"SHOULD NOT\" ask for it - UTF-8 in the text of a part, which reads like a header field, is an 8-bit body (RFC 6152), and is relayed to a next hop without SMTPUTF8: a guard")]
        [Property("Finding", "O-40")]
        public async Task UTF_8_in_the_text_of_a_part_is_relayed_without_SMTPUTF8([Values] Boolean NextHopOffersIt)
        {

            var script = new SmtpServerScript { Extensions = NextHopOffersIt ? NextHopWithSmtpUtf8 : NextHopWithoutSmtpUtf8 };
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayMultipart(nextHop, SubmissionClientTests.Utf8PartText.PartHeader, SubmissionClientTests.Utf8PartText.Text, false, SmtpUtf8: false);

            Assert.Multiple(() => {
                Assert.That(run.Relayed.Status,                                  Is.EqualTo(QueueItemStatus.Delivered),                          run.Explain(nextHop));
                Assert.That(SubmissionClientTests.Utf8LinesArrived(script),      Is.EqualTo(new[] { SubmissionClientTests.Utf8PartText.Text }), run.Explain(nextHop));
                Assert.That(script.Transactions.SingleOrDefault()?.MailFromLine, Does.Contain(" BODY=8BITMIME").And.Not.Contain("SMTPUTF8"),     run.Explain(nextHop));
            });

        }

        #endregion

        #region D-21: the bounce of such a message

        public static IEnumerable<TestCaseData> ReturnedMessagesWithUtf8InPartHeaders()

            => SubmissionClientTests.Utf8PartHeaders.Select(part =>
                   new TestCaseData(part.PartHeader, part.Nested).
                       SetName    ($"UTF-8 in {part.Name}: the message is returned as message/global").
                       SetProperty("Finding", "D-21"));

        [TestCaseSource(nameof(ReturnedMessagesWithUtf8InPartHeaders))]
        [Description("RFC 6532 §3.7: a message is a \"message/global message\" if \"it contains 8-bit UTF-8 values in the header fields of body parts\"; RFC 6533 §4.2: message/global is the type \"used for returning the content\" of a message with UTF-8 headers")]
        public async Task A_returned_message_with_UTF_8_in_the_header_of_a_part_is_message_global(String[] PartHeader, Boolean Nested)
        {

            await using var nextHop = NextHopRefusing("550 5.1.1 No such user");

            var run    = await RelayMultipart(nextHop, PartHeader, "Exercise 1", Nested, SmtpUtf8: true);
            var bounce = run.Reports.SingleOrDefault()?.MessageContent;

            Assert.That(bounce, Is.Not.Null, run.Explain(nextHop));

            var returned = ReportParts(bounce!).Last();

            Assert.That(returned.Part,                                                   Does.Contain("The exercise is attached."), "the whole message" + run.Explain(nextHop));
            Assert.That(IsAscii(returned.Part) || returned.ContentType == "message/global", Is.True,
                        $"a {returned.ContentType} with UTF-8 in the header of a part:" + run.Explain(nextHop));

        }


        [Test(Description = "RFC 6532 §3.7, RFC 2046 §5.2.1: a message whose only UTF-8 is in the text of a part is message/rfc822 - a guard")]
        [Property("Finding", "D-21")]
        public async Task A_returned_message_with_UTF_8_in_the_text_of_a_part_is_message_rfc822()
        {

            await using var nextHop = NextHopRefusing("550 5.1.1 No such user");

            var run    = await RelayMultipart(nextHop, SubmissionClientTests.Utf8PartText.PartHeader, SubmissionClientTests.Utf8PartText.Text, false, SmtpUtf8: false);
            var bounce = run.Reports.SingleOrDefault()?.MessageContent;

            Assert.That(bounce,                                Is.Not.Null,                 run.Explain(nextHop));
            Assert.That(ReportParts(bounce!).Last().ContentType, Is.EqualTo("message/rfc822"), run.Explain(nextHop));

        }

        #endregion

    }

}
