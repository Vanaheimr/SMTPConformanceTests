using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// What <see cref="MimeMessageBuilder"/> writes into a header when the text an application gives
    /// it is unusual: text that looks like an encoded word (RFC 2047 §7), white space where a line is
    /// folded (RFC 5322 §3.2.5, §4.2), an address that is no addr-spec (§3.4.1, §3.2.3).
    /// </summary>
    [TestFixture]
    public sealed class HeaderWritingTests
    {

        private static MimeMessageBuilder Builder(String Subject = "A subject", MailboxAddress? To = null)
        {

            var builder = new MimeMessageBuilder {
                              From     = new MailboxAddress("Mary Smith", "mary@example.net"),
                              Subject  = Subject,
                              Body     = new MimeTextPart("Hello.\r\n")
                          };

            builder.To.Add(To ?? new MailboxAddress(null, "john@example.org"));

            return builder;

        }

        /// <summary>
        /// The raw value of a header field, still folded.
        /// </summary>
        private static String Raw(MimeMessageBuilder Builder, String Name)
            => MessageGrammar.Fields(MessageGrammar.Text(Builder.ToBytes())).First(field => field.Name == Name).Raw;

        /// <summary>
        /// The words of a field that begin with "=?" and end with "?=", and are no encoded word.
        /// </summary>
        private static IEnumerable<String> FalseEncodedWords(String Value)
            => Regex.Split(Value, @"[ \t\r\n]+").Where(word => word.Length > 3 && word.StartsWith("=?", StringComparison.Ordinal) &&
                                                                                  word.EndsWith  ("?=", StringComparison.Ordinal) &&
                                                              !MessageGrammar.EncodedWord().IsMatch(word));


        #region E-46: text that looks like an encoded word

        [TestCase("The pattern =?foo?= in a header",              Category = TestCategories.KnownIssue)]
        [TestCase("How to write =?UTF-8?Q?=C3=A4?= in a subject", Category = TestCategories.KnownIssue)]
        [TestCase("=?iso-8859-1?q?this is no encoded word?=",     Category = TestCategories.KnownIssue)]
        [TestCase("What does x =? y mean?")]
        [TestCase("Is a==b?=c or not =?")]
        [TestCase("Gr\u00FC\u00DFe =?foo?=")]
        [Description("RFC 2047 §7: \"A mail composing program claiming compliance with this specification MUST ensure that any string of non-white-space printable ASCII characters within a '*text' or '*ctext' that begins with \"=?\" and ends with \"?=\" be a valid 'encoded-word'\" - and what the application wrote is what is read")]
        [Property("Finding", "E-46")]
        public void A_subject_that_looks_like_an_encoded_word_is_read_as_it_was_written(String Subject)
        {

            var builder = Builder(Subject);

            Assert.Multiple(() => {
                Assert.That(FalseEncodedWords(Raw(builder, "Subject")),           Is.Empty);
                Assert.That(MimeMessage.Parse(builder.ToBytes()).Subject,         Is.EqualTo(Subject));
            });

        }


        [TestCase("John =?foo?= Doe",             Category = TestCategories.KnownIssue)]
        [TestCase("=?UTF-8?Q?J=C3=B6rg?=",        Category = TestCategories.KnownIssue)]
        [TestCase("John =? Doe")]
        [TestCase("J\u00F6rg")]
        [Description("RFC 2047 §7: \"any 'word' within a 'phrase' that begins with \"=?\" and ends with \"?=\" must be a valid 'encoded-word'\" - the display name of a mailbox")]
        [Property("Finding", "E-46")]
        public void A_display_name_that_looks_like_an_encoded_word_is_read_as_it_was_written(String Name)
        {

            var builder = Builder(To: new MailboxAddress(Name, "john@example.org"));

            Assert.Multiple(() => {
                Assert.That(FalseEncodedWords(Raw(builder, "To")),                Is.Empty);
                Assert.That(MimeMessage.Parse(builder.ToBytes()).To.Single(),     Is.EqualTo(new MailboxAddress(Name, "john@example.org")));
            });

        }

        #endregion

        #region E-47: a folded line of white space and nothing else

        public static IEnumerable<TestCaseData> SubjectsWithSpaces()
        {

            static TestCaseData Case(String Subject, String What, Boolean Open)
            {
                var testCase = new TestCaseData(Subject).SetName($"No line of a folded Subject is white space alone: {What}").SetProperty("Finding", "E-47");
                return Open ? testCase.SetCategory(TestCategories.KnownIssue) : testCase;
            }

            yield return Case(new String('x', 69) + " ",                          "a space after a line of 78 characters",                     true);
            yield return Case(new String('x', 69) + "  " + new String('y', 77),   "two spaces between two words of a line each",               true);
            yield return Case(new String('x', 60) + new String(' ', 90) + "y",    "ninety spaces",                                             true);
            yield return Case("Two  spaces and  two more",                        "two spaces in a short line",                                false);
            yield return Case(new String('x', 69) + " " + new String('y', 77),    "one space between two words of a line each",                false);

        }

        [TestCaseSource(nameof(SubjectsWithSpaces))]
        [Description("RFC 5322 §2.2.3, §3.2.2: FWS = ([*WSP CRLF] 1*WSP) / obs-FWS - a line of white space between two others is obs-FWS = 1*WSP *(CRLF 1*WSP) (§4.2), and §4: obsolete forms \"MUST NOT be generated\"; at the end of unstructured = (*([FWS] VCHAR) *WSP) no line break may stand before the white space at all. A reader that trims lines takes such a line for the end of the header")]
        public void No_line_of_a_folded_subject_is_white_space_alone(String Subject)
        {

            var builder = Builder(Subject);

            Assert.Multiple(() => {
                Assert.That(MessageGrammar.Lines(Raw(builder, "Subject")).Skip(1).Where(line => line.Trim(' ', '\t').Length == 0),  Is.Empty);
                Assert.That(MimeMessage.Parse(builder.ToBytes()).Subject,                                                           Is.EqualTo(Subject.Trim()));
            });

        }

        #endregion

        #region E-48: an address that is no addr-spec

        // RFC 5322 §3.4.1, §3.2.3, §3.2.4, of printable US-ASCII.
        private static readonly Regex AddrSpec = new (@"\A(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*|""(?:[\x20\x21\x23-\x5B\x5D-\x7E]|\\[\x20-\x7E])*"")@[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*\z");

        [TestCase("john..doe@example.org",   Category = TestCategories.KnownIssue)]
        [TestCase(".john@example.org",       Category = TestCategories.KnownIssue)]
        [TestCase("john.@example.org",       Category = TestCategories.KnownIssue)]
        [TestCase("john@example..org",       Category = TestCategories.KnownIssue)]
        [TestCase("john.doe@example.org")]
        [TestCase("o'hara+list!x@example.org")]
        [Description("RFC 5322 §3.4.1: addr-spec = local-part \"@\" domain, local-part = dot-atom / quoted-string / obs-local-part, domain = dot-atom / ...; §3.2.3: dot-atom-text = 1*atext *(\".\" 1*atext) - \"john..doe\" is no dot-atom, and no obs-local-part = word *(\".\" word) either. What the builder writes into To is an addr-spec, in quotes where it needs them - or it refuses the address, as it refuses others")]
        [Property("Finding", "E-48")]
        public void An_address_is_written_as_an_addr_spec_or_refused(String Address)
        {

            String written;

            try
            {
                written = MessageGrammar.Unfold(Raw(Builder(To: new MailboxAddress(null, Address)), "To")).Trim();
            }
            catch (ArgumentException)
            {
                Assert.That(Address, Does.Not.Match(AddrSpec), "an addr-spec is not refused");
                return;
            }

            Assert.That(written, Does.Match(AddrSpec));

        }

        #endregion

    }

}
