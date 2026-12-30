using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 6376 §3.4.3: the "simple" body canonicalization as the DKIM verifier applies it - "*CRLF"
    /// at the end of the body is one CRLF, and nothing else changes. A last line of a character
    /// that is not a letter - a control character RFC 5322 §3.5 has as text - is a line like any
    /// other, not an empty one. Every signature here is a valid signature over what it says, made
    /// by the suite's own signer, and verified by <see cref="DNSVerifier.VerifyDkimAsync"/>, the
    /// verification the server applies to inbound mail, against the test's DNS.
    /// </summary>
    [TestFixture]
    public sealed class DkimSimpleBodyTests
    {

        #region Setup

        private const String Author = "author.test";

        private static String Message(String Body)

            => $"From: <news@{Author}>\r\n" +
               "To: <alice@hermod.test>\r\n" +
               "Subject: DKIM simple body\r\n" +
               $"Message-ID: <{Guid.NewGuid():N}@{Author}>\r\n" +
               "Date: Thu, 10 Dec 2026 10:00:00 +0000\r\n" +
               "\r\n" +
               Body;

        private static StubDnsClient Publish(TestDkimKey Key)
        {
            var dns = new StubDnsClient();
            dns.Answer(Key.RecordName, DNSResourceRecordTypes.TXT, Key.Record());
            return dns;
        }

        private static async Task<(DkimResult Result, String? Details, String? Domain)> Verify(StubDnsClient Dns, String SignedMessage)
            => await new DNSVerifier(Dns, new CapturingLogger()).VerifyDkimAsync(Encoding.UTF8.GetBytes(SignedMessage));

        /// <summary>
        /// Bodies whose last line holds a control character and nothing else - text by RFC 5322
        /// §3.5 - and one where empty lines follow it.
        /// </summary>
        internal static IEnumerable<TestCaseData> LastLinesOfAControlCharacter(String Finding, String Name)
        {

            TestCaseData Case(String What, String Body)
                => new TestCaseData(Body).SetName(Name.Replace("{0}", What))
                                         .SetProperty("Finding", Finding);

            yield return Case("a DOS end-of-file, 1A",                   "Report attached.\r\n\x1A\r\n");
            yield return Case("an ESC, 1B",                              "Report attached.\r\n\x1B\r\n");
            yield return Case("a DEL, 7F",                               "Report attached.\r\n\x7F\r\n");
            yield return Case("a DOS end-of-file and two empty lines",   "Report attached.\r\n\x1A\r\n\r\n\r\n");

        }

        private static IEnumerable<TestCaseData> LastLines()
            => LastLinesOfAControlCharacter("V-43", "A simple body whose last line is {0} verifies");

        #endregion


        #region V-43: a last line of a control character is a line

        [TestCaseSource(nameof(LastLines))]
        [Description("RFC 6376 §3.4.3: \"The \"simple\" body canonicalization algorithm ignores all empty lines at the end of the message body. An empty line is a line of zero length after removal of the line terminator\", \"It makes no other changes to the message body\"; RFC 5322 §3.5: text = %d1-9 / %d11 / %d12 / %d14-127 - a last line of a control character is no empty line, and a valid signature c=relaxed/simple over it verifies")]
        public async Task A_simple_body_whose_last_line_is_a_control_character_verifies(String Body)
        {

            using var key = new TestDkimKey(Author);

            var signed = key.SignCanonicalized(Message(Body), "relaxed/simple");

            var (result, details, _) = await Verify(Publish(key), signed);

            Assert.That(result, Is.EqualTo(DkimResult.Pass), details);

        }


        [TestCase("Report attached.\x1A\r\n",          TestName = "A simple body whose last line ends in a control character verifies")]
        [TestCase("Report\x1B attached.\r\n\r\n\r\n",  TestName = "A simple body with a control character inside a line and empty lines after it verifies")]
        [Description("RFC 6376 §3.4.3: a control character among the other characters of a line, also of the last one, and empty lines at the end that are ignored - a valid signature c=relaxed/simple verifies (a guard for V-43)")]
        [Property("Finding", "V-43")]
        public async Task A_simple_body_with_a_control_character_in_a_line_verifies(String Body)
        {

            using var key = new TestDkimKey(Author);

            var signed = key.SignCanonicalized(Message(Body), "relaxed/simple");

            var (result, details, _) = await Verify(Publish(key), signed);

            Assert.That(result, Is.EqualTo(DkimResult.Pass), details);

        }


        [Test(Description = "RFC 6376 §3.4.3: \"converts \"*CRLF\" at the end of the body to a single \"CRLF\"\" - empty lines added to the end of a body signed simple leave the signature valid, a line of a control character added there does not: it is no empty line (a guard for V-43)")]
        [Property("Finding", "V-43")]
        public async Task Empty_lines_added_to_a_simple_body_are_ignored_a_line_of_a_control_character_is_not()
        {

            using var key = new TestDkimKey(Author);

            var signed = key.SignCanonicalized(Message("Report attached.\r\n"), "relaxed/simple");

            var (empty, detailsE, _) = await Verify(Publish(key), signed + "\r\n\r\n");
            var (eof,   detailsC, _) = await Verify(Publish(key), signed + "\x1A\r\n");

            Assert.Multiple(() => {
                Assert.That(empty, Is.EqualTo(DkimResult.Pass), detailsE);
                Assert.That(eof,   Is.EqualTo(DkimResult.Fail), detailsC);
            });

        }

        #endregion

    }

}
