using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// The read receipt of <see cref="EMail.CreateReadReceipt"/> - which the server's
    /// MdnGeneratingMailStorage sends, too - when the name of the reader, the reader's address or the message
    /// read is not US-ASCII: its From (RFC 5322 §3.4, RFC 2047 §5), the encoding its parts name (RFC 2045
    /// §6.2), and the fields and the media types of an internationalized one (RFC 6533 §3, §5).
    /// </summary>
    [TestFixture]
    public sealed class ReadReceiptHeaderTests
    {

        private static EMail Receipt(EMailAddress Reader, params String[] Fields)
            => EMail.Parse([ "From: mary@example.net", "Disposition-Notification-To: mary@example.net", "Message-ID: <1@example.net>", .. Fields, "", "Text." ]).
                     CreateReadReceipt(Reader)!;

        private static EMailAddress Reader(String Address, String? Name = null)
            => new (SimpleEMailAddress.Parse(Address), Name);

        private static String Text(EMail Mail)
            => String.Join("\r\n", Mail.ToText());


        #region K-21: the From of a read receipt

        [TestCase("Doe, John",            Category = TestCategories.KnownIssue)]
        [TestCase("J\u00F6rg M\u00FCller", Category = TestCategories.KnownIssue)]
        [TestCase("John (Sales)",         Category = TestCategories.KnownIssue)]
        [TestCase("John <the man>")]
        [TestCase("John Doe")]
        [Description("RFC 5322 §3.4: mailbox = name-addr / addr-spec, name-addr = [display-name] angle-addr, display-name = phrase - a name with a comma is a quoted-string (§3.2.4), or the field names two mailboxes, one of which is none; a parenthesis begins a comment; and RFC 2047 §5 (3) has a name that is not US-ASCII as encoded words")]
        [Property("Finding", "K-21")]
        public void The_From_of_a_read_receipt_names_its_reader(String Name)
        {

            var text = Text(Receipt(Reader("john@example.org", Name)));
            var from = MimeMessage.Parse(Encoding.UTF8.GetBytes(text)).From;

            Assert.Multiple(() => {
                Assert.That(MessageGrammar.HeaderSection(text).All(Char.IsAscii),  Is.True, "US-ASCII");
                Assert.That(from,                                                  Is.EqualTo(new[] { new MailboxAddress(Name, "john@example.org") }));
            });

        }

        #endregion

        #region K-22: the parts of a read receipt, and what they say of themselves

        public static IEnumerable<TestCaseData> Receipts()
        {

            static TestCaseData Case(String Reader, String[] Fields, String What, Boolean Open)
            {
                var testCase = new TestCaseData(Reader, Fields).SetName($"The parts of a read receipt are what they say: {What}").SetProperty("Finding", "K-22");
                return Open ? testCase.SetCategory(TestCategories.KnownIssue) : testCase;
            }

            yield return Case("j\u00F6rg@b\u00FCcher.test",  [ "Subject: Hi" ],                    "a reader whose address is internationalized",  true);
            yield return Case("john@example.org",            [ "Subject: Gr\u00FC\u00DFe" ],       "a message with UTF-8 in its header",           true);
            yield return Case("john@example.org",            [ "Subject: Hi" ],                    "a message and a reader in US-ASCII",           false);

        }

        [TestCaseSource(nameof(Receipts))]
        [Description("RFC 2045 §6.1: \"Content-Transfer-Encoding: 7BIT\" is assumed where there is none, §6.2: \"Labelling unencoded data containing 8bit characters as \"7bit\" is not allowed\" - of the three parts of a read receipt, and of the multipart they are in")]
        public void The_parts_of_a_read_receipt_are_what_they_say(String ReaderAddress, String[] Fields)
        {

            var root = MimeMessage.Parse(Encoding.UTF8.GetBytes(Text(Receipt(Reader(ReaderAddress), Fields)))).Root;

            Assert.That(root.Descendants().Where (part => part.ContentTransferEncoding == "7bit" && part.RawBody.ToArray().Any(octet => octet > 127)).
                                           Select(part => part.ToString()),
                        Is.Empty);

        }

        #endregion

        #region K-23: an internationalized read receipt

        [TestCase("j\u00F6rg@b\u00FCcher.test",      "message/global-disposition-notification", "utf-8",  Category = TestCategories.KnownIssue)]
        [TestCase("john@example.org",                "message/disposition-notification",        "rfc822")]
        [Description("RFC 6533 §5: \"The second part of the multipart/report uses a new media type, message/global-disposition-notification\", and \"systems generating a message/global-disposition-notification body part (typically a mail user agent) SHOULD use the UTF-8 address type for all addresses containing characters outside the ASCII repertoire\" - message/disposition-notification and its address type rfc822 are US-ASCII (RFC 8098 §3.1, RFC 3464 §2.1.2)")]
        [Property("Finding", "K-23")]
        public void A_reader_with_an_internationalized_address_is_named_with_the_address_type_utf_8(String Address, String MediaType, String AddressType)
        {

            var notification = MimeMessage.Parse(Encoding.UTF8.GetBytes(Text(Receipt(Reader(Address), "Subject: Hi")))).Root.Children[1];
            var recipient    = notification.GetText().Split('\n').Single(line => line.StartsWith("Final-Recipient:", StringComparison.Ordinal))["Final-Recipient:".Length..];

            Assert.Multiple(() => {
                Assert.That(notification.ContentType.MimeType,                     Is.EqualTo(MediaType));
                Assert.That(recipient.Split(';')[0].Trim().ToLowerInvariant(),     Is.EqualTo(AddressType));
                Assert.That(recipient.Split(';')[1].Trim(),                        Is.EqualTo(Address));
            });

        }


        [TestCase("Subject: Gr\u00FC\u00DFe", "message/global-headers", Category = TestCategories.KnownIssue)]
        [TestCase("Subject: Hi",              "text/rfc822-headers")]
        [Description("RFC 6533 §5: \"When generating an MDN for a UTF-8 header message, the third part of the multipart/report contains the returned content (message/global) or header (message/global-headers), same as for DSNs\"")]
        [Property("Finding", "K-23")]
        public void The_header_of_an_internationalized_message_is_returned_as_message_global_headers(String Subject, String MediaType)

            => Assert.That(MimeMessage.Parse(Encoding.UTF8.GetBytes(Text(Receipt(Reader("john@example.org"), Subject)))).Root.Children[2].ContentType.MimeType,
                           Is.EqualTo(MediaType));

        #endregion

    }

}
