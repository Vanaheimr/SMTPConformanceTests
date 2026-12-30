using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The end of the message a DSN returns (RFC 3461 §6.2: "The third component of the
    /// multipart/report consists of the original message or some portion thereof"), and the
    /// close delimiter after it. RFC 2046 §5.1.1: "The boundary delimiter MUST occur at the
    /// beginning of a line, i.e., following a CRLF". A message whose last line has no CRLF gets
    /// one before the delimiter; so does one whose last line is a control character, or a
    /// character of no weight in a collation, alone.
    /// </summary>
    [TestFixture]
    public sealed class DsnReturnedMessageEndTests
    {

        #region Setup

        private static readonly DateTimeOffset Arrival = new (2026, 12, 10, 9, 0, 0, TimeSpan.Zero);

        private const String Header = "From: <sender@client.example>\r\nTo: <a@remote.example>\r\nSubject: Report\r\n\r\n";

        /// <summary>
        /// The DSN of a failure for a message with the given body, the whole message returned.
        /// </summary>
        private static String Bounce(String Body)

            => new DsnGenerator(new SMTPServerConfig { Hostname = "mx.hermod.test" }).
                   Generate("sender@client.example", null, null, Arrival, Header + Body,
                            [ new DsnRecipient("a@remote.example", DsnAction.Failed, "5.1.1", null, "mx.remote.example",
                                               "smtp; 550 5.1.1 No such user", Arrival.AddMinutes(1)) ]);

        /// <summary>
        /// Whether the DSN ends with the message, a CRLF of its own when the message had none at
        /// its end, and the close delimiter on a line of its own.
        /// </summary>
        private static Boolean EndsWithTheMessageAndTheCloseDelimiter(String Dsn, String Body)
        {

            var boundary = ReportMail.Parameter(ReportMail.Headers(Dsn)["Content-Type"], "boundary");
            var message  = Header + Body;
            var ending   = message.EndsWith("\r\n", StringComparison.Ordinal) ? message : message + "\r\n";

            return Dsn.EndsWith(ending + "--" + boundary + "--\r\n", StringComparison.Ordinal);

        }

        #endregion


        #region D-19: the close delimiter after a last line of a control character

        private static IEnumerable<TestCaseData> LastLinesWithoutCrLf()
        {

            static TestCaseData Case(String Body, String Name)
                => new TestCaseData(Body).SetName($"The close delimiter follows a CRLF after a last line of {Name}")
                                         .SetProperty("Finding", "D-19");

            yield return Case("Report attached.\r\n\x1A",   "a DOS end-of-file");
            yield return Case("Report attached.\r\n\x1B",   "an ESC");
            yield return Case("Report attached.\r\n\x7F",   "a DEL");
            yield return Case("Report attached.\r\n​", "a ZERO WIDTH SPACE");
            yield return Case("Report attached.\r\n­", "a SOFT HYPHEN");

        }

        [TestCaseSource(nameof(LastLinesWithoutCrLf))]
        [Description("RFC 2046 §5.1.1: \"The boundary delimiter MUST occur at the beginning of a line, i.e., following a CRLF\"; RFC 3461 §6.2: the failed message returned as the third part - a last line of one control character, or of a character of no weight in a collation, with no CRLF after it, gets a CRLF before the close delimiter, as a last line of text does")]
        public void The_close_delimiter_of_a_DSN_follows_a_CRLF_after_a_last_line_of_a_control_character(String Body)
        {

            var dsn = Bounce(Body);

            Assert.That(EndsWithTheMessageAndTheCloseDelimiter(dsn, Body), Is.True, dsn[^60..].Replace("\r\n", "⏎"));

        }

        [TestCase("Report attached.",               TestName = "The close delimiter follows a CRLF after a last line of text without one")]
        [TestCase("Report attached.\r\n",           TestName = "The close delimiter follows the CRLF of the message")]
        [TestCase("Report attached.\r\n\x1A\r\n",   TestName = "The close delimiter follows the CRLF after a last line of a DOS end-of-file")]
        [Description("RFC 2046 §5.1.1: \"The boundary delimiter MUST occur at the beginning of a line\" - after a last line of text without a CRLF, after a message ending in one, after a control character on a line that ends in one (a guard for D-19)")]
        [Property("Finding", "D-19")]
        public void The_close_delimiter_of_a_DSN_is_on_a_line_of_its_own(String Body)
        {

            var dsn = Bounce(Body);

            Assert.That(EndsWithTheMessageAndTheCloseDelimiter(dsn, Body), Is.True, dsn[^60..].Replace("\r\n", "⏎"));

        }

        #endregion

    }

}
