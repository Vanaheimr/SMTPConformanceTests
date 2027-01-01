using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// Messages that are not quite what RFC 5322 has, and what is made of them: an answer and a read
    /// receipt to one whose Message-ID is no msg-id (§3.6.4, RFC 8098 §3.2.5), a date whose zone .NET has
    /// no offset for (§3.3), a message with 8-bit data attached to another (RFC 2045 §6.2, RFC 6532 §3.7).
    /// </summary>
    [TestFixture]
    public sealed class ReplyToUnusualMessageTests
    {

        private static MimeMessage Received(String Header)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes($"From: Mary <mary@example.net>\r\n{Header}Subject: A question\r\n\r\nText.\r\n"));

        private static String Written(Action<MimeMessageBuilder> Fill)
        {

            var builder = new MimeMessageBuilder {
                              From     = new MailboxAddress("John", "john@example.org"),
                              Subject  = "Re: A question",
                              Body     = new MimeTextPart("An answer.\r\n")
                          };

            builder.To.Add(new MailboxAddress(null, "mary@example.net"));
            Fill(builder);

            return MessageGrammar.Text(builder.ToBytes());

        }

        #region E-51: an answer to a message whose Message-ID is no msg-id

        [TestCase("Message-ID: <20261230.12345>\r\n",                                  Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID: 20261230.12345\r\n",                                    Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID: <a b@example.net>\r\n",                                 Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID: <J\u00F6rg@example.net>\r\n",                           Category = TestCategories.KnownIssue)]
        [TestCase("References: <1@example.net> <12345>\r\nMessage-ID: <2@example.net>\r\n", Category = TestCategories.KnownIssue)]
        [TestCase("References: <1@example.net>\r\nMessage-ID: <2@example.net>\r\n")]
        [TestCase("")]
        [Description("RFC 5322 §3.6.4: \"The \"In-Reply-To:\" field will contain the contents of the \"Message-ID:\" field of the message to which this one is a reply\", \"The \"References:\" field will contain the contents of the parent's \"References:\" field (if any) followed by the contents of the parent's \"Message-ID:\" field (if any)\" - and a Message-ID that is no msg-id is no reason not to answer: the message ids that are some are in the answer, what is in the others is no matter of this test")]
        [Property("Finding", "E-51")]
        public void A_message_can_be_answered_whatever_its_Message_ID_is(String Header)
        {

            var original = Received(Header);
            var answer   = "";

            Assert.That(() => answer = Written(builder => {
                                           builder.InReplyTo. AddRange(MailReplies.InReplyTo (original));
                                           builder.References.AddRange(MailReplies.References(original));
                                       }),
                        Throws.Nothing);

            Assert.Multiple(() => {
                Assert.That(MessageGrammar.MalformedHeaderLines(answer),  Is.Empty);
                foreach (var id in new[] { "<1@example.net>", "<2@example.net>" }.Where(Header.Contains))
                    Assert.That(MessageGrammar.Value(answer, "References"), Does.Contain(id));
            });

        }

        #endregion

        #region K-18, K-19, K-20: when a read receipt is made

        private static String Receipt(String Header)
            => MessageGrammar.Text(DispositionNotification.Build(Received($"Disposition-Notification-To: mary@example.net\r\n{Header}"),
                                                                 new MailboxAddress("John", "john@example.org"),
                                                                 "Suite",
                                                                 DateTimeOffset.UnixEpoch).ToBytes());


        [TestCase("Message-ID: <20261230.12345>\r\n",         Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID: <a b@example.net>\r\n",        Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID: <J\u00F6rg@example.net>\r\n",  Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID: <1@example.net>\r\n")]
        [TestCase("")]
        [Description("RFC 8098 §3.2.5: the Original-Message-ID field \"MUST be present if and only if the original message contained a Message-ID header field\" - \"Original-Message-ID\" \":\" msg-id. One that is no msg-id is no reason to make no receipt at all, which the reader agreed to")]
        [Property("Finding", "K-18")]
        public void A_read_receipt_is_made_whatever_the_Message_ID_is(String Header)
        {

            var receipt = "";

            Assert.That(() => receipt = Receipt(Header),  Throws.Nothing);
            Assert.That(receipt,                          Does.Contain("\r\nDisposition: manual-action/MDN-sent-manually; displayed\r\n"));
            Assert.That(receipt.All(Char.IsAscii),        Is.True, "7bit, as its parts say");

            if (Header.Contains("<1@"))
                Assert.That(receipt,                      Does.Contain("\r\nOriginal-Message-ID: <1@example.net>\r\n"));

        }


        private const String Notification = "Content-Type: multipart/report; report-type=disposition-notification; boundary=b\r\n";

        [TestCase(Notification,                                                       false, Category = TestCategories.KnownIssue)]
        [TestCase("Content-Type: multipart/report; report-type=delivery-status; boundary=b\r\n", true)]
        [TestCase("",                                                                 true)]
        [Description("RFC 8098 §2.1: \"An MDN MUST NOT itself have a Disposition-Notification-To header field. An MDN MUST NOT be generated in response to an MDN.\" - one that asks for an MDN nonetheless asks for none; EMail.CreateReadReceipt makes none for it")]
        [Property("Finding", "K-19")]
        public void A_read_receipt_asks_for_no_read_receipt(String Header, Boolean Asks)

            => Assert.That(DispositionNotification.RequestedBy(Received($"Disposition-Notification-To: mary@example.net\r\n{Header}"))?.Address,
                           Is.EqualTo(Asks ? "mary@example.net" : null));


        [TestCase("signed-receipt=required,pkcs7-signature\r\n",                      false, Category = TestCategories.KnownIssue)]
        [TestCase("a=optional,x; signed-receipt = REQUIRED , pkcs7-signature\r\n",     false, Category = TestCategories.KnownIssue)]
        [TestCase("signed-receipt=optional,pkcs7-signature\r\n",                      true)]
        [TestCase("a=optional,required\r\n",                                          true)]
        [Description("RFC 8098 §2.2: \"An importance of \"required\" indicates that interpretation of the disposition-notification-parameter is necessary for proper generation of an MDN in response to this request. An importance of \"optional\" indicates that an MUA that does not understand the meaning of this disposition-notification-parameter MAY generate an MDN in response anyway\" - for one that is required there is no such MAY, and Hermod understands none")]
        [Property("Finding", "K-20")]
        public void A_request_with_a_required_parameter_nobody_understands_is_not_answered(String Options, Boolean Asks)
        {

            var header = $"Disposition-Notification-To: mary@example.net\r\nDisposition-Notification-Options: {Options}";

            Assert.Multiple(() => {

                Assert.That(DispositionNotification.RequestedBy(Received(header)) is not null, Is.EqualTo(Asks), "DispositionNotification.RequestedBy");

                Assert.That(EMail.Parse([ "From: mary@example.net", .. header.TrimEnd().Split("\r\n"), "Subject: A question", "", "Text." ]).
                                  CreateReadReceipt(EMailAddress.Parse("john@example.org")) is not null,       Is.EqualTo(Asks), "EMail.CreateReadReceipt");

            });

        }

        #endregion

        #region E-52: a zone .NET has no offset for

        [TestCase("Thu, 31 Dec 2026 10:00:00 +1500",  "2026-12-30T19:00:00", Category = TestCategories.KnownIssue)]
        [TestCase("Thu, 31 Dec 2026 10:00:00 -2330",  "2027-01-01T09:30:00", Category = TestCategories.KnownIssue)]
        [TestCase("Thu, 31 Dec 2026 10:00:00 +1400",  "2026-12-30T20:00:00")]
        [TestCase("Thu, 31 Dec 2026 10:00:00 -1200",  "2026-12-31T22:00:00")]
        [Description("RFC 5322 §3.3: zone = (FWS ( \"+\" / \"-\" ) 4DIGIT) / obs-zone, \"+hhmm means +(hh * 60 + mm) minutes\", and of its digits only \"the last two digits of the zone MUST be within the range 00 through 59\" - a zone of more than 14 hours is a valid one, and the date it stands in is one")]
        [Property("Finding", "E-52")]
        public void A_date_with_a_zone_of_more_than_14_hours_is_a_date(String Date, String Utc)
        {

            Assert.That(MimeDate.TryParse(Date, out var date), Is.True);
            Assert.That(date.UtcDateTime.ToString("s", System.Globalization.CultureInfo.InvariantCulture), Is.EqualTo(Utc));

        }

        #endregion

        #region E-53, E-54: a message with 8-bit data, attached

        private static readonly Byte[] EightBit  = Encoding.UTF8.GetBytes("From: mary@example.net\r\nSubject: Hi\r\nMIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: 8bit\r\n\r\nGr\u00FC\u00DFe\r\n");
        private static readonly Byte[] SevenBit  = Encoding.ASCII.GetBytes("From: mary@example.net\r\nSubject: Hi\r\n\r\nHello\r\n");
        private static readonly Byte[] Binary    = Encoding.ASCII.GetBytes("From: mary@example.net\r\nSubject: Hi\r\n\r\n" + new String('x', 1200) + "\r\n");

        public static IEnumerable<TestCaseData> AttachedMessages()
        {

            static TestCaseData Case(Byte[] Message, Boolean Nested, String Expected, String What)
            {
                var testCase = new TestCaseData(Message, Nested, Expected).SetName($"A multipart is labelled as what is in it: {What}").SetProperty("Finding", "E-53");
                return Expected == "7bit" ? testCase : testCase.SetCategory(TestCategories.KnownIssue);
            }

            yield return Case(EightBit, false, "8bit",   "a message with 8-bit text");
            yield return Case(EightBit, true,  "8bit",   "a message with 8-bit text, in a multipart of the multipart");
            yield return Case(Binary,   false, "binary", "a message with a line of 1200 characters");
            yield return Case(SevenBit, false, "7bit",   "a 7-bit message");

        }

        [TestCaseSource(nameof(AttachedMessages))]
        [Description("RFC 2045 §6.1: \"Content-Transfer-Encoding: 7BIT\" is assumed if the field is not present, §6.2: \"The proper Content-Transfer-Encoding label must always be used. Labelling unencoded data containing 8bit characters as \"7bit\" is not allowed, nor is labelling unencoded non-line-oriented data as anything other than \"binary\" allowed\", §6.4: a multipart may have \"7bit\", \"8bit\" or \"binary\"")]
        public void A_multipart_is_labelled_as_what_is_in_it(Byte[] Message, Boolean Nested, String Expected)
        {

            MimeEntity body = new MimeMultipart("mixed", [ new MimeTextPart("See below."), new MimeAttachedMessage(Message) ]);

            if (Nested)
                body = new MimeMultipart("mixed", [ body, new MimeTextPart("The end.") ]);

            var root = MimeMessage.Parse(Encoding.Latin1.GetBytes(Written(builder => builder.Body = body))).Root;

            Assert.That(root.Descendants().Where(part => part.ContentType.IsMultipart).Select(part => part.ContentTransferEncoding),
                        Is.All.EqualTo(Expected));

        }


        [TestCase(true,  Category = TestCategories.KnownIssue)]
        [TestCase(false)]
        [Description("RFC 6532 §3.7: a message is a \"message/global message\" if \"it contains 8-bit UTF-8 header values as specified in this document\", or in the header fields of body parts - a header in ISO-8859-1, which is wrong in every message, is no UTF-8: the message is attached as message/rfc822")]
        [Property("Finding", "E-54")]
        public void A_message_with_a_header_in_ISO_8859_1_is_no_message_global(Boolean Latin1)
        {

            var text = "From: mary@example.net\r\nSubject: Gr\u00FC\u00DFe\r\n\r\nHello\r\n";

            Assert.That(new MimeAttachedMessage(Latin1 ? Encoding.Latin1.GetBytes(text) : Encoding.UTF8.GetBytes(text)).IsGlobal,
                        Is.EqualTo(!Latin1));

        }

        #endregion

    }

}
