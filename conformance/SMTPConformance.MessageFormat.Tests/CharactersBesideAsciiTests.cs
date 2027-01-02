using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// Characters beside US-ASCII where none belongs - in an encoded word, in a percent-encoded
    /// parameter value -, and where some senders put them: what the reader makes of them.
    /// </summary>
    [TestFixture]
    public sealed class CharactersBesideAsciiTests
    {

        private const String NoRequirement = "RFC 2047 §2 has an encoded-text of \"Any printable ASCII character other than \"?\" or SPACE\", RFC 2231 §7 an extended-other-values of percent-encoded octets and attribute-char: a character beside US-ASCII is in neither, and no RFC says what a reader makes of it. Hermod takes it as it is - a letter; an emoji, which is two Char of .NET, became two U+FFFD. ";

        private static MimeMessage Message(String Header)
            => MimeMessage.Parse(Encoding.UTF8.GetBytes($"From: a@example.org\r\n{Header}\r\nMIME-Version: 1.0\r\n\r\nText\r\n"));


        [TestCase("=?UTF-8?Q?Gr=C3=BC=C3=9Fe_\u00FC?=",         "Gr\u00FC\u00DFe \u00FC")]
        [TestCase("=?UTF-8?Q?Gr=C3=BC=C3=9Fe_\U0001F600?=",     "Gr\u00FC\u00DFe \U0001F600",  Category = TestCategories.KnownIssue)]
        [TestCase("=?UTF-8?Q?Gr=C3=BC=C3=9Fe?= \U0001F600",     "Gr\u00FC\u00DFe \U0001F600")]
        [Property("Finding", "E-100")]
        [Description(NoRequirement)]
        public void A_character_in_an_encoded_word_is_taken_as_it_is(String Subject, String Expected)
            => Assert.That(Message($"Subject: {Subject}").Subject, Is.EqualTo(Expected));


        [TestCase("filename*=UTF-8''Gr\u00FC%C3%9Fe.pdf",                      "Gr\u00FC\u00DFe.pdf")]
        [TestCase("filename*=UTF-8''\U0001F600%20Gr%C3%BC%C3%9Fe.pdf",         "\U0001F600 Gr\u00FC\u00DFe.pdf",  Category = TestCategories.KnownIssue)]
        [TestCase("filename*0*=UTF-8''\U0001F600%20; filename*1*=Gr%C3%BC%C3%9Fe.pdf",  "\U0001F600 Gr\u00FC\u00DFe.pdf",  Category = TestCategories.KnownIssue)]
        [TestCase("filename=\"\U0001F600.pdf\"",                                "\U0001F600.pdf")]
        [Property("Finding", "E-100")]
        [Description(NoRequirement)]
        public void A_character_in_a_percent_encoded_file_name_is_taken_as_it_is(String Parameter, String Expected)
            => Assert.That(Message($"Content-Disposition: attachment; {Parameter}").Root.FileName, Is.EqualTo(Expected));

    }

}
