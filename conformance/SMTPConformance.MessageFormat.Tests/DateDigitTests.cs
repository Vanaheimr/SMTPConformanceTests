using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// The digits of a date: RFC 5322 §3.3 and §4.3 write hour, minute, second and zone of DIGIT, and RFC 5234
    /// Appendix B.1 has DIGIT = %x30-39 - "0" to "9" of ASCII. Digits of other scripts - Arabic-Indic,
    /// Extended Arabic-Indic, Devanagari, fullwidth - are no date-time: a Date field written with them
    /// is read as no date, and the message is read nonetheless.
    /// </summary>
    [TestFixture]
    public sealed class DateDigitTests
    {

        #region E-39: a date with digits other than ASCII

        public static IEnumerable<TestCaseData> DatesWithOtherDigits()
        {

            static TestCaseData Case(String Date, String What)
                => new TestCaseData(Date).SetName($"A Date with digits other than ASCII is no date, and the message is read: {What}")
                                         .SetProperty("Finding", "E-39");

            yield return Case("Thu, 10 Dec 2026 ١٠:٣٠:٠٠ +0000", "the time in Arabic-Indic digits");
            yield return Case("Thu, 10 Dec 2026 ۱۰:۳۰ +0000",               "the time in Extended Arabic-Indic digits");
            yield return Case("Thu, 10 Dec 2026 १०:३०:०० +0000", "the time in Devanagari digits");
            yield return Case("Thu, 10 Dec 2026 １０:３０:００ +0000", "the time in fullwidth digits");
            yield return Case("Thu, 10 Dec 2026 10:30:00 +٠١٠٠",            "the zone in Arabic-Indic digits");

        }

        [TestCaseSource(nameof(DatesWithOtherDigits))]
        [Description("RFC 5322 §3.3: time-of-day = hour \":\" minute [ \":\" second ], hour = 2DIGIT / obs-hour, obs-hour = [CFWS] 2DIGIT [CFWS], zone = (FWS ( \"+\" / \"-\" ) 4DIGIT) / obs-zone; RFC 5234 Appendix B.1: DIGIT = %x30-39 - a Date written with the digits of another script is no date-time: MimeDate.TryParse answers false, as a TryParse does, and MimeMessage and EMail read the message with no date, as they read one whose Date is no date")]
        public void A_date_with_digits_other_than_ASCII_is_no_date_and_the_message_is_read(String Date)
        {

            static (T? Value, Exception? Thrown) Try<T>(Func<T> Read)
            {
                try               { return (Read(), null); }
                catch (Exception e) { return (default, e); }
            }

            var (parsed,  parseThrew)   = Try(() => (Boolean?) MimeDate.TryParse(Date, out _));
            var (message, messageThrew) = Try(() => MimeMessage.Parse(Encoding.UTF8.GetBytes($"From: <alice@example.org>\r\nDate: {Date}\r\nSubject: digits\r\n\r\nBody.\r\n")));
            var (mail,    mailThrew)    = Try(() => EMail.Parse([ "From: <alice@example.org>", $"Date: {Date}", "Subject: digits", "", "Body." ]));

            Assert.Multiple(() => {
                Assert.That(parseThrew?.Message,    Is.Null,              "MimeDate.TryParse throws nothing");
                Assert.That(parsed,                 Is.False,             "no date-time");
                Assert.That(messageThrew?.Message,  Is.Null,              "MimeMessage.Parse throws nothing");
                Assert.That(message?.Date,          Is.Null,              "MimeMessage reads no date");
                Assert.That(mailThrew?.Message,     Is.Null,              "EMail.Parse throws nothing");
                Assert.That(mail?.Subject,          Is.EqualTo("digits"), "EMail reads the message");
            });

        }


        [TestCase("Thu, 10 Dec 2026 10:30:00 +0000",  TestName = "A Date in ASCII digits is read (a guard for E-39)")]
        [TestCase("Thu, 10 Dec 2026 10:30 -0130",     TestName = "A Date in ASCII digits without seconds is read (a guard for E-39)")]
        [Description("RFC 5322 §3.3: a date-time in ASCII digits is a date")]
        [Property("Finding", "E-39")]
        public void A_date_in_ASCII_digits_is_read(String Date)
        {

            Assert.Multiple(() => {
                Assert.That(MimeDate.TryParse(Date, out var date), Is.True);
                Assert.That(date.Day,    Is.EqualTo(10));
                Assert.That(date.Minute, Is.EqualTo(30));
            });

        }

        #endregion

    }

}
