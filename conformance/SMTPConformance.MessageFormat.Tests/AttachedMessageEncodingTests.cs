using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// A file whose media type is message/rfc822 - a saved .eml - attached as it is. RFC 2046 §5.2.1: "No
    /// encoding other than "7bit", "8bit", or "binary" is permitted for the body of a "message/rfc822" entity."
    /// E-70 is the same of the older builder's AddAttachment.
    /// </summary>
    [TestFixture]
    public sealed class AttachedMessageEncodingTests
    {

        #region E-91: a message attached as a file

        private static String Written(String ContentType)

            => Encoding.Latin1.GetString(
                   new MimeMessageBuilder {
                       From     = new MailboxAddress(null, "a@example.org"),
                       Subject  = "attached",
                       Body     = new MimeMultipart("mixed", [
                                      new MimeTextPart("See the message."),
                                      new MimeAttachment(Encoding.ASCII.GetBytes("From: <b@example.org>\r\nSubject: inner\r\n\r\nInner text.\r\n"), ContentType, "saved.eml")
                                  ])
                   }.ToBytes());


        [Test(Description = "RFC 2046 §5.2.1: \"No encoding other than \"7bit\", \"8bit\", or \"binary\" is permitted for the body of a \"message/rfc822\" entity\"; RFC 2045 §6.4: it is \"EXPRESSLY FORBIDDEN to use any encodings other than \"7bit\", \"8bit\", or \"binary\" with any composite media type\" - whether it goes out as a message, or as a file of another type, is the builder's choice")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "E-91")]
        public void A_message_attached_as_a_file_is_not_encoded_as_one()
        {

            var part = Regex.Match(Written("message/rfc822"), @"Content-Type: [^\r\n]*(\r\n[ \t][^\r\n]*)*\r\nContent-Transfer-Encoding: base64", RegexOptions.IgnoreCase).Value;

            Assert.That(part, Does.Not.Contain("message/rfc822"), part);

        }


        [TestCase("application/octet-stream",  TestName = "A file of any other type is base64: application/octet-stream (a guard for E-91)")]
        [TestCase("application/pdf",           TestName = "A file of any other type is base64: application/pdf (a guard for E-91)")]
        [Property("Finding", "E-91")]
        [Description("RFC 2045 §6.8: base64 is for arbitrary octets - of a discrete media type")]
        public void A_file_of_any_other_type_is_base64(String ContentType)
        {

            Assert.That(Written(ContentType), Does.Match($@"(?i)Content-Type: {Regex.Escape(ContentType)}[^\r\n]*(\r\n[ \t][^\r\n]*)*\r\nContent-Transfer-Encoding: base64"));

        }

        #endregion

    }

}
