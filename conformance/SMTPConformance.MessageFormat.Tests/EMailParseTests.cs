using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// <see cref="EMail.Parse"/>, which the server's mail storages read a message with, and
    /// <see cref="EMailBodypart"/>: a From that names no mailbox (RFC 6854 §2.1), a multipart that is not
    /// closed, or that goes on after it was (RFC 2046 §5.1.1, §5.1.2), a digest (§5.1.5) - and a
    /// Content-Description that is not US-ASCII, as it is written (RFC 2045 §8).
    /// </summary>
    [TestFixture]
    public sealed class EMailParseTests
    {

        private static EMail Parsed(String Message)
            => EMail.Parse(Message.Split("\r\n"));

        private static String[] Texts(EMailBodypart Part)
            => [.. Part.NestedBodyparts.Select(part => String.Join("|", part.MailBody))];


        #region E-55: a From without a mailbox

        [TestCase("From: The automatic system:;",        Category = TestCategories.KnownIssue)]
        [TestCase("From: undisclosed",                   Category = TestCategories.KnownIssue)]
        [TestCase("From:")]
        [TestCase("From: Mary <mary@example.net>")]
        [TestCase("From: The team: mary@example.net;")]
        [Description("RFC 6854 §2.1: \"The from field consists of the field name \"From\" and a comma-separated list of one or more addresses (either mailbox or group syntax)\" - a group may be empty, \"The automatic system:;\" is a From of no mailbox; and one that is none at all, as spam has it, is no reason not to read the rest of the message")]
        [Property("Finding", "E-55")]
        public void A_message_is_read_when_its_From_names_no_mailbox(String From)
        {

            EMail? mail = null;

            Assert.That(() => mail = Parsed($"{From}\r\nSubject: Hi\r\n\r\nText."),  Throws.Nothing);
            Assert.That(mail!.Subject,                                               Is.EqualTo("Hi"));
            Assert.That(mail.From?.Address.ToString(),                               Is.EqualTo(From.Contains('@') ? "mary@example.net" : null));

        }

        #endregion

        #region E-56, E-57, E-58: the parts of a multipart

        private const String Inner = "Content-Type: multipart/mixed; boundary=inner\r\n\r\n--inner\r\n\r\none\r\n--inner\r\n\r\ntwo\r\n";

        [Test, Category(TestCategories.KnownIssue), Property("Finding", "E-56")]
        [Description("RFC 2046 §5.1.2: \"an improperly truncated \"multipart\" entity may not have any terminating boundary marker\", and \"It is essential that such entities be handled correctly when they are themselves imbedded inside of another \"multipart\" structure. MIME implementations are therefore required to recognize outer level boundary markers at ANY level of inner nesting\" - the outer delimiter ends the last part of the inner multipart, and the part is one")]
        public void The_last_part_of_an_inner_multipart_that_is_not_closed_is_read()
        {

            var mail = Parsed($"From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=outer\r\n\r\n--outer\r\n{Inner}--outer\r\n\r\nthree\r\n--outer--\r\n");

            Assert.Multiple(() => {
                Assert.That(mail.Body!.NestedBodyparts.Count(),           Is.EqualTo(2));
                Assert.That(Texts(mail.Body.NestedBodyparts.First()),     Is.EqualTo(new[] { "one", "two" }));
            });

        }


        [TestCase("--inner\r\n\r\none\r\n--inner\r\n\r\ntwo",     Category = TestCategories.KnownIssue)]
        [TestCase("--inner\r\n\r\none\r\n--inner\r\n\r\ntwo\r\n--inner--")]
        [Description("RFC 2046 §5.1.2: an improperly truncated multipart \"can turn up operationally due to mail system malfunctions\" - no requirement of its own for the outermost one; MimeMessage reads its last part")]
        [Property("Finding", "E-56")]
        public void The_last_part_of_a_truncated_message_is_read(String Body)

            => Assert.That(Texts(Parsed($"From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=inner\r\n\r\n{Body}").Body!),
                           Is.EqualTo(new[] { "one", "two" }));


        [TestCase("--b--\r\nThe epilogue.\r\n--b\r\n\r\nafter the end\r\n--b--\r\n",  Category = TestCategories.KnownIssue)]
        [TestCase("--b--\r\nThe epilogue.\r\n")]
        [TestCase("--b--")]
        [Description("RFC 2046 §5.1.1: \"The boundary delimiter line following the last body part is a distinguished delimiter that indicates that no further body parts will follow\", and of what comes after it: \"implementations must ignore anything that appears before the first boundary delimiter line or after the last one\" - MimeMessage reads one part; what EMail reads as a second and a third is shown by no other reader")]
        [Property("Finding", "E-57")]
        public void Nothing_after_the_closing_delimiter_is_a_part(String End)
        {

            var message = $"From: mary@example.net\r\nContent-Type: multipart/mixed; boundary=b\r\n\r\n--b\r\n\r\none\r\n{End}";

            Assert.Multiple(() => {
                Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes(message)).Root.Children, Has.Count.EqualTo(1), "MimeMessage");
                Assert.That(Texts(Parsed(message).Body!),                                      Is.EqualTo(new[] { "one" }), "EMail");
            });

        }


        [TestCase("",                            "message/rfc822", Category = TestCategories.KnownIssue)]
        [TestCase("Content-Type: text/plain\r\n", "text/plain")]
        [Description("RFC 2046 §5.1.5: \"in a digest, the default Content-Type value for a body part is changed from \"text/plain\" to \"message/rfc822\"\"")]
        [Property("Finding", "E-58")]
        public void A_part_of_a_digest_is_a_message_by_default(String PartHeader, String MediaType)

            => Assert.That(Parsed($"From: mary@example.net\r\nContent-Type: multipart/digest; boundary=b\r\n\r\n--b\r\n{PartHeader}\r\nFrom: john@example.org\r\nSubject: One\r\n\r\nText.\r\n--b--\r\n").
                               Body!.NestedBodyparts.Single().ContentType!.ToString().Split(';')[0].Trim(),
                           Is.EqualTo(MediaType));

        #endregion

        #region E-59: a Content-Description

        [TestCase("Gr\u00FC\u00DFe aus K\u00F6ln",                             Category = TestCategories.KnownIssue)]
        [TestCase("The signature\r\nX-Injected: yes",                         Category = TestCategories.KnownIssue)]
        [TestCase("A picture of the Space Shuttle")]
        [Description("RFC 2045 §8: \"The description is presumed to be given in the US-ASCII character set, although the mechanism specified in RFC 2047 may be used for non-US-ASCII Content-Description values\"; RFC 5322 §2.2: \"A field body MUST NOT include CR and LF except when used in \"folding\" and \"unfolding\"\" - a part is written with a description in US-ASCII in its field, or refused")]
        [Property("Finding", "E-59")]
        public void A_Content_Description_is_written_in_US_ASCII_and_in_its_field(String Description)
        {

            String text;

            try
            {

                var builder = new TextEMailBuilder {
                                  From     = EMailAddress.Parse("mary@example.net"),
                                  Subject  = "Hi",
                                  Text     = "See below."
                              };

                builder.To.Add(EMailAddress.Parse("john@example.org")!);
                builder.Attachments.Add(new EMailBodypart(ContentTypeBuilder:       _ => new MailContentType(MailContentTypes.text_plain),
                                                          ContentTransferEncoding:  "7bit",
                                                          ContentDescription:       Description,
                                                          Content:                  [ "An attachment." ]));

                text = String.Join("\r\n", builder.AsImmutable.ToText());

            }
            catch (ArgumentException)
            {
                Assert.That(Description, Does.Contain("\r\n"), "only a line break is refused");
                return;
            }

            var part = MimeMessage.Parse(Encoding.UTF8.GetBytes(text)).Root.Children[1];

            Assert.Multiple(() => {
                Assert.That(text.All(Char.IsAscii),                               Is.True, "US-ASCII");
                Assert.That(part.Headers.Get("X-Injected"),                       Is.Null);
                if (!Description.Contains('\r'))
                    Assert.That(part.Headers.GetText("Content-Description"),      Is.EqualTo(Description));
            });

        }

        #endregion

    }

}
