using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class SubmissionClientTests
    {

        #region C-29: control characters in an envelope address

        /// <summary>
        /// Send one message with the envelope given - the mailboxes as an application hands them
        /// over - through a scripted server: the result, and the server for what it was sent.
        /// </summary>
        private static async Task<(MailSentStatus Result, ScriptedSmtpServer Server, SmtpServerScript Script)> SendEnvelope(String MailFrom, String RcptTo)
        {

            var script  = new SmtpServerScript();
            var server  = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server);

            var envelope = new EMailEnvelop(EMailAddressList.Create(SimpleEMailAddress.Parse(MailFrom)),
                                            EMailAddressList.Create(SimpleEMailAddress.Parse(RcptTo)),
                                            Message("hello").Mail);

            var result = await client.Send(envelope, NumberOfRetries: 0);
            await server.WhenIdleAsync();

            return (result, server, script);

        }


        // RFC 5321 §4.1.2: ASCII "control characters" (decimal value 0-31 and 127) "MUST NOT be used
        // in MAIL or RCPT commands"; §2.3.8: CR and LF only as the CRLF that ends a line.
        private static Boolean HasControlCharacter(String Line)
            => Line.Any(character => character < ' ' || character == '\x7F');

        // The command and its path, without the parameters after it.
        private static String PathOfCommand(String Line)
            => Line.IndexOf('>') is var end and >= 0 ? Line[..(end + 1)] : Line;


        public static IEnumerable<TestCaseData> ControlCharactersInTheEnvelope()
        {

            static TestCaseData Case(String MailFrom, String RcptTo, String What)
                => new TestCaseData(MailFrom, RcptTo).SetName($"No control character goes into MAIL or RCPT: {What}")
                                                     .SetProperty("Finding", "C-29");

            yield return Case("app@client.example",                         "you@scripted.test\r\nRCPT TO:<postmaster",               "CR LF and a command in the domain of a recipient");
            yield return Case("app@client.example",                         "you\r\nRCPT TO:<postmaster>\r\nNOOP <x@scripted.test",   "CR LF and a command in the local part of a recipient");
            yield return Case("app@client.example\r\nRCPT TO:<postmaster",  "you@scripted.test",                                      "CR LF and a command in the reverse-path");
            yield return Case("app@client.example",                         "you@scripted.test\nRCPT TO:<postmaster",                 "a bare LF in the domain of a recipient");
            yield return Case("app@client.example",                         "you@scripted.test\rRCPT TO:<postmaster",                 "a bare CR in the domain of a recipient");
            yield return Case("app@client.example",                         "you\there@scripted.test",                                "an HT in the local part of a recipient");

        }


        [TestCaseSource(nameof(ControlCharactersInTheEnvelope))]
        [Description("RFC 5321 §4.1.2: \"Systems MUST NOT define mailboxes in such a way as to require the use in SMTP of non-ASCII characters (octets with the high order bit set to one) or ASCII \"control characters\" (decimal value 0-31 and 127). These characters MUST NOT be used in MAIL or RCPT commands or other commands that require mailbox names\"; §2.3.8: \"SMTP client implementations MUST NOT transmit these characters except when they are intended as line terminators\" - an envelope address with CR, LF or another control character is sent in no MAIL or RCPT, and the command the address carries is sent as none of its own")]
        public async Task No_control_character_goes_into_MAIL_or_RCPT(String MailFrom, String RcptTo)
        {

            var (_, server, script) = await SendEnvelope(MailFrom, RcptTo);
            await using var _ = server;

            var envelopeLines = server.Sessions.SelectMany(session => session.Received).Select(received => received.Line).
                                       Where (line => line.Latin1.StartsWith("MAIL", StringComparison.OrdinalIgnoreCase) ||
                                                      line.Latin1.StartsWith("RCPT", StringComparison.OrdinalIgnoreCase)).
                                       ToArray();

            Assert.Multiple(() => {
                Assert.That(envelopeLines.Where(line => line.Terminator != Core.RawSmtp.LineTerminator.CRLF || HasControlCharacter(line.Latin1)).Select(line => line.ToString()),
                            Is.Empty, "a MAIL or RCPT with a control character in it, or not ended by CR LF" + Explain(server));
                Assert.That(script.Commands.Count(command => command.Line.StartsWith("RCPT", StringComparison.OrdinalIgnoreCase)),
                            Is.LessThanOrEqualTo(1), "one recipient was given, and no more may be named to the server" + Explain(server));
            });

        }


        [TestCase("app@client.example",  "first.last@scripted.test",   TestName = "An envelope of plain mailboxes is sent as it is (a guard for C-29)")]
        [TestCase("a-b+c@client.example", "you@sub.scripted.test",     TestName = "An envelope with atext specials and a subdomain is sent as it is (a guard for C-29)")]
        [Description("RFC 5321 §4.1.2: mailboxes without control characters go into MAIL and RCPT as they are")]
        [Property("Finding", "C-29")]
        public async Task An_envelope_without_control_characters_is_sent(String MailFrom, String RcptTo)
        {

            var (result, server, script) = await SendEnvelope(MailFrom, RcptTo);
            await using var _ = server;

            var transaction = script.Transactions.SingleOrDefault();

            Assert.Multiple(() => {
                Assert.That(result,                     Is.EqualTo(MailSentStatus.ok),                Explain(server));
                Assert.That(transaction?.MailFromLine,                       Does.StartWith($"MAIL FROM:<{MailFrom}>"),          Explain(server));
                Assert.That(transaction?.RcptToLines.Select(PathOfCommand),  Is.EqualTo(new[] { $"RCPT TO:<{RcptTo}>" }),        Explain(server));
            });

        }

        #endregion

    }

}
