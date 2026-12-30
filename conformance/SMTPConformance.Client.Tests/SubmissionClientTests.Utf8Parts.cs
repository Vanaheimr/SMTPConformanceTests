using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// An internationalized message whose own header is US-ASCII: UTF-8 is in the header fields of its
    /// body parts only - the name of an attachment as many programs write it. RFC 6532 §3.7: a message
    /// is a "message/global message" if "it contains 8-bit UTF-8 header values", or if "it contains
    /// 8-bit UTF-8 values in the header fields of body parts".
    /// </summary>
    public sealed partial class SubmissionClientTests
    {

        #region Setup

        /// <summary>
        /// The header fields that make a message a multipart, and its body: a text, and a part of its
        /// own with the given header fields and text.
        /// </summary>
        internal static (String[] Header, String[] Body) MultipartWith(String[] PartHeader, String PartText, Boolean Nested)
        {

            String[] part = [ .. PartHeader, "", PartText ];

            if (Nested)
                part = [ "Content-Type: multipart/mixed; boundary=\"inner\"", "",
                         "--inner", .. part,
                         "--inner--" ];

            return ([ "MIME-Version: 1.0",
                      "Content-Type: multipart/mixed; boundary=\"outer\"" ],
                    [ "--outer",
                      "Content-Type: text/plain; charset=us-ascii", "",
                      "The exercise is attached.",
                      "--outer", .. part,
                      "--outer--" ]);

        }

        /// <summary>
        /// Header fields of a body part with UTF-8 in them, and whether the part is one of a multipart
        /// in the multipart.
        /// </summary>
        internal static readonly (String Name, String[] PartHeader, Boolean Nested)[] Utf8PartHeaders = [
            ("the file name of an attachment",             [ "Content-Type: text/plain; charset=us-ascii", "Content-Disposition: attachment; filename=\"Übung.txt\"" ], false),
            ("the description of a part of a part",        [ "Content-Type: text/plain; charset=us-ascii", "Content-Description: Schöne Grüße" ],                     true)
        ];

        /// <summary>
        /// A part whose header is US-ASCII, and whose UTF-8 text reads like a header field.
        /// </summary>
        internal static readonly (String[] PartHeader, String Text) Utf8PartText
            = ([ "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: 8bit" ], "Content-Description: Schöne Grüße");

        private static EMailEnvelop MultipartMessage(String[] PartHeader, String PartText, Boolean Nested)
        {

            var (header, body) = MultipartWith(PartHeader, PartText, Nested);

            return new (EMail.Parse([
                            "From: app@client.example",
                            "To: you@scripted.test",
                            "Subject: exercise",
                            .. header,
                            "",
                            .. body
                        ]));

        }

        /// <summary>
        /// The lines with UTF-8 in them that arrived.
        /// </summary>
        internal static String[] Utf8LinesArrived(SmtpServerScript Script)
        {
            lock (Script.Transactions)
                return [ .. Script.Transactions.SelectMany(ArrivedLines).
                                                Where     (line => line.Any(octet => octet > 0x7F)).
                                                Select    (Encoding.UTF8.GetString) ];
        }

        #endregion


        #region C-32: UTF-8 in the header fields of the body parts only

        public static IEnumerable<TestCaseData> MessagesWithUtf8InPartHeaders()

            => Utf8PartHeaders.SelectMany(part => new[] {

                   new TestCaseData(part.PartHeader, part.Nested, false).
                       SetName    ($"UTF-8 in {part.Name}: a server without SMTPUTF8 does not get the message").
                       SetProperty("Finding", "C-32"),

                   new TestCaseData(part.PartHeader, part.Nested, true).
                       SetName    ($"UTF-8 in {part.Name}: the message goes with SMTPUTF8 to a server that offers it").
                       SetProperty("Finding", "C-32")

               });

        [TestCaseSource(nameof(MessagesWithUtf8InPartHeaders))]
        [Description("RFC 6532 §3.7: a message is an internationalized one if \"it contains 8-bit UTF-8 values in the header fields of body parts\", and such messages \"MUST only be transmitted as authorized by [RFC6531]\"; RFC 6531 §3.5: the client \"MUST NOT send an internationalized message to an SMTP server that does not support SMTPUTF8\", §3.4: it \"MUST supply the SMTPUTF8 parameter with the MAIL command\" where the message requires it")]
        public async Task UTF_8_in_the_header_of_a_part_needs_SMTPUTF8(String[] PartHeader, Boolean Nested, Boolean ServerOffersIt)
        {

            var script = new SmtpServerScript { Extensions = ServerOffersIt ? WithSmtpUtf8 : WithoutSmtpUtf8 };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server);

            var result = await client.Send(MultipartMessage(PartHeader, "Exercise 1", Nested), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            if (!ServerOffersIt)
            {
                Assert.That(Utf8LinesArrived(script), Is.Empty, "no header field with UTF-8 in it" + Explain(server));
                return;
            }

            var transaction = script.Transactions.SingleOrDefault();

            // A client that encodes the field (RFC 2231, RFC 2047) needs no SMTPUTF8.
            Assert.Multiple(() => {
                Assert.That(result, Is.EqualTo(MailSentStatus.ok), Explain(server));
                Assert.That(Utf8LinesArrived(script).Length == 0 || transaction?.MailFromLine?.Contains(" SMTPUTF8") == true, Is.True,
                            $"UTF-8 in a header field after \"{transaction?.MailFromLine}\"" + Explain(server));
            });

        }


        [Test(Description = "RFC 6531 §3.4: a message that does not need SMTPUTF8 \"SHOULD NOT\" ask for it - UTF-8 in the text of a part, which reads like a header field, is an 8-bit body (RFC 6152), and goes to a server without SMTPUTF8: a guard")]
        [Property("Finding", "C-32")]
        public async Task UTF_8_in_the_text_of_a_part_needs_no_SMTPUTF8([Values] Boolean ServerOffersIt)
        {

            var script = new SmtpServerScript { Extensions = ServerOffersIt ? WithSmtpUtf8 : WithoutSmtpUtf8 };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server);

            var result = await client.Send(MultipartMessage(Utf8PartText.PartHeader, Utf8PartText.Text, false), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var transaction = script.Transactions.SingleOrDefault();

            Assert.Multiple(() => {
                Assert.That(result,                    Is.EqualTo(MailSentStatus.ok),               Explain(server));
                Assert.That(Utf8LinesArrived(script),  Is.EqualTo(new[] { Utf8PartText.Text }),     "the text as it is" + Explain(server));
                Assert.That(transaction?.MailFromLine, Does.Contain(" BODY=8BITMIME"),              Explain(server));
                Assert.That(transaction?.MailFromLine, Does.Not.Contain("SMTPUTF8"),                Explain(server));
            });

        }

        #endregion

    }

}
