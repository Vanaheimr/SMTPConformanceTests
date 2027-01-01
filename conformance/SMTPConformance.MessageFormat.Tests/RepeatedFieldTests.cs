using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// A message with a header field more than once that may be there once: what
    /// <see cref="EMail"/> has of it, and who the message goes to.
    /// </summary>
    [TestFixture]
    public sealed class RepeatedFieldTests
    {

        private static EMail Read(String Fields)
            => EMail.Parse([ .. Fields.Split("\r\n"), "", "Text." ]);


        #region E-79: the recipients in several fields of one name

        private const String RFC5322_4_5_3 = "RFC 5322 §4.5.3: \"When multiple occurrences of destination address fields occur in a message, they SHOULD be treated as if the address list in the first occurrence of the field is combined with the address lists of the subsequent occurrences by adding a comma and concatenating\" - a SHOULD";

        [TestCase("To: one@example.org\r\nTo: two@example.org",                                     "one@example.org two@example.org", Category = TestCategories.KnownIssue)]
        [TestCase("To: one@example.org\r\nTo: two@example.org\r\nCc: three@example.org\r\nCc: four@example.org", "one@example.org two@example.org three@example.org four@example.org", Category = TestCategories.KnownIssue)]
        [TestCase("To: one@example.org\r\nBcc: two@example.org\r\nBcc: three@example.org",          "one@example.org two@example.org three@example.org", Category = TestCategories.KnownIssue)]
        [TestCase("To: one@example.org\r\nTo: undisclosed-recipients:;",                            "one@example.org", Category = TestCategories.KnownIssue)]
        [TestCase("To: one@example.org, two@example.org\r\nCc: three@example.org",                  "one@example.org two@example.org three@example.org")]
        [Description(RFC5322_4_5_3 + ". The envelope MailSender and SMTPSubmissionClient send an EMail with is made of these fields: a recipient that is not read is sent nothing, and nobody is told")]
        [Property("Finding", "E-79")]
        public void The_recipients_of_every_destination_field_are_in_the_envelope(String Fields, String Recipients)

            => Assert.That(new EMailEnvelop(Read("From: app@example.net\r\n" + Fields)).RcptTo.Select(recipient => recipient.Address.ToString()),
                           Is.EquivalentTo(Recipients.Split(' ')));


        [Test(Description = RFC5322_4_5_3 + ", and MimeMessage reads them so (a guard)")]
        [Property("Finding", "E-79")]
        public void MimeMessage_has_the_recipients_of_every_destination_field()

            => Assert.That(MimeMessage.Parse("To: one@example.org\r\nTo: two@example.org\r\n\r\nText."u8.ToArray()).To.Select(mailbox => mailbox.Address),
                           Is.EqualTo(new[] { "one@example.org", "two@example.org" }));

        #endregion

        #region E-80: one of several fields that may be there once

        [TestCase("From",        "mary@example.net",                      "mallory@example.com",              Category = TestCategories.KnownIssue)]
        [TestCase("Subject",     "one",                                   "two",                              Category = TestCategories.KnownIssue)]
        [TestCase("Message-ID",  "<1@example.net>",                       "<2@example.net>",                  Category = TestCategories.KnownIssue)]
        [TestCase("Date",        "Fri, 01 Jan 2027 10:00:00 +0000",       "Sat, 02 Jan 2027 10:00:00 +0000",  Category = TestCategories.KnownIssue)]
        [Description("No requirement: RFC 5322 §3.6 has each of these fields once at most, and §4.5 says \"Except for destination address fields [...] the interpretation of multiple occurrences of fields is unspecified\" - but one message has one sender: EMail.From was the last field, where EMail.GetEMailHeader(\"From\"), MimeMessage.From and the DMARC check have the first. What was checked is not what is shown")]
        [Property("Finding", "E-80")]
        public void EMail_has_one_answer_to_a_field_that_is_there_twice(String Name, String First, String Second)
        {

            static String Of(EMail Mail, String Name)
                => Name switch {
                       "From"        => Mail.From!.Address.ToString(),
                       "Subject"     => Mail.Subject,
                       "Message-ID"  => $"<{Mail.MessageId}>",
                       _             => Mail.Date.ToString("O", System.Globalization.CultureInfo.InvariantCulture)
                   };

            var both = Read($"{Name}: {First}\r\n{Name}: {Second}");

            Assert.Multiple(() => {
                Assert.That(both.GetEMailHeader(Name),  Is.EqualTo(First),                                    "the field asked for by its name");
                Assert.That(Of(both, Name),             Is.EqualTo(Of(Read($"{Name}: {First}"), Name)),       "the property");
            });

        }

        #endregion

    }

}
