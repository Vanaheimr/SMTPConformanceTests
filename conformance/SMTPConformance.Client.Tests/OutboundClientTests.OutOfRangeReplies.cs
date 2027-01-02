using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 §4.2: a reply code whose first digit is none of 2, 3, 4 and 5.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region A reply code that is out of range (O-61)

        public static IEnumerable<TestCaseData> OutOfRangeReplies()
        {

            static TestCaseData Case(String Name, SendStatus Expected, Func<SmtpServerScript> Script, Boolean Open = true)
            {
                var test = new TestCaseData(Script, Expected).SetName($"A reply code out of range is a fatal error: {Name}").SetProperty("Finding", "O-61");
                return Open ? test.SetCategory(TestCategories.KnownIssue) : test;
            }

            yield return Case("650 to MAIL",                  SendStatus.PermFail, () => new SmtpServerScript { MailReply      = "650 5.0.0 no such digit" });
            yield return Case("150 to MAIL",                  SendStatus.PermFail, () => new SmtpServerScript { MailReply      = "150 wait" });
            yield return Case("999 to the end of the data",   SendStatus.PermFail, () => new SmtpServerScript { EndOfDataReply = "999 who knows" });

            // The guards: a code in the range is read by its first digit.
            yield return Case("459 to MAIL is a 4yz",         SendStatus.TempFail, () => new SmtpServerScript { MailReply      = "459 later" }, Open: false);
            yield return Case("599 to MAIL is a 5yz",         SendStatus.PermFail, () => new SmtpServerScript { MailReply      = "599 never" }, Open: false);

        }


        [TestCaseSource(nameof(OutOfRangeReplies))]
        [Description("RFC 5321 §4.2: \"SMTP servers MUST NOT send reply codes whose first digits are other than 2, 3, 4, or 5. Clients that receive such out-of-range codes SHOULD normally treat them as fatal errors and terminate the mail transaction\" - a message that is tried again for days treats it as a failure for now")]
        public async Task A_reply_code_out_of_range_is_a_fatal_error(Func<SmtpServerScript> Script, SendStatus Expected)
        {

            await using var server = ScriptedSmtpServer.Start(Script());

            var result = await SendDirect(server, Envelope([ "you@outbound.test" ]));

            Assert.That(result.Status, Is.EqualTo(Expected), $"{result.ResponseCode} {result.ResponseText}" + Explain(server));

        }

        #endregion

    }

}
