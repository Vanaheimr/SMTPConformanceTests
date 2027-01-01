using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// The white space of a date-time that the obsolete syntax does not ask for: RFC 5322 §3.3 has
    /// time = time-of-day zone and zone = (FWS ( "+" / "-" ) 4DIGIT) / obs-zone, and §4.3 begins obs-zone
    /// with the letters of the zone; obs-day = [CFWS] 1*2DIGIT [CFWS] and obs-year = [CFWS] 2*DIGIT [CFWS]
    /// have theirs in brackets.
    /// </summary>
    [TestFixture]
    public sealed class ObsoleteDateSpacingTests
    {

        #region E-87: a date-time without the white space

        private static readonly DateTimeOffset Expected = new (1997, 11, 21, 9, 55, 6, TimeSpan.Zero);

        public static IEnumerable<TestCaseData> WithoutWhiteSpace()
        {

            static TestCaseData Case(String Date, Boolean Open = true)
            {
                var test = new TestCaseData(Date).SetName($"A date-time without the white space the obsolete syntax leaves out is read: {Date}{(Open ? "" : " (a guard for E-87)")}").
                                                  SetProperty("Finding", "E-87");
                return Open ? test.SetCategory(TestCategories.KnownIssue) : test;
            }

            yield return Case("Fri, 21 Nov 1997 09:55:06GMT");
            yield return Case("21 Nov 97 04:55:06EST");
            yield return Case("21 Nov 97 09:55:06(comment)GMT",  Open: false);
            yield return Case("Fri, 21Nov1997 09:55:06 +0000");
            yield return Case("21Nov97 09:55:06 GMT");

            yield return Case("Fri, 21 Nov 1997 09:55:06 GMT",   Open: false);
            yield return Case("Fri,21 Nov 1997 04:55:06 -0500",  Open: false);

        }

        [TestCaseSource(nameof(WithoutWhiteSpace))]
        [Description("RFC 5322 §3.3: time = time-of-day zone, zone = (FWS ( \"+\" / \"-\" ) 4DIGIT) / obs-zone; §4.3: obs-day = [CFWS] 1*2DIGIT [CFWS], obs-year = [CFWS] 2*DIGIT [CFWS], obs-zone = \"UT\" / \"GMT\" / \"EST\" / ...; §4: the obsolete forms \"MUST be accepted and parsed by a conformant receiver\" - the time of the message, not midnight, and not no date at all")]
        public void A_date_time_without_the_white_space_the_obsolete_syntax_leaves_out_is_read(String Date)
        {

            var message = MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: <alice@example.org>\r\nDate: {Date}\r\nSubject: spacing\r\n\r\nBody.\r\n"));

            Assert.That(message.Date?.ToUniversalTime(), Is.EqualTo(Expected));

        }

        #endregion

    }

}
