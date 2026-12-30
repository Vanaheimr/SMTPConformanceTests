using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class OutboundClientTests
    {

        #region O-39: control characters in an envelope address

        /// <summary>
        /// Relay one message with the envelope given - the mailboxes as an application hands them to
        /// MailSender.SendDirectAsync - to the scripted server as smart host.
        /// </summary>
        private static async Task<(SendResult Result, ScriptedSmtpServer Server, SmtpServerScript Script)> RelayEnvelope(String MailFrom, String RcptTo)
        {

            var script  = new SmtpServerScript();
            var server  = ScriptedSmtpServer.Start(script);

            var envelope = new EMailEnvelop(EMailAddressList.Create(SimpleEMailAddress.Parse(MailFrom)),
                                            EMailAddressList.Create(SimpleEMailAddress.Parse(RcptTo)),
                                            Envelope([ "you@outbound.test" ]).Mail);

            var result = await SendDirect(server, envelope);

            return (result, server, script);

        }


        public static IEnumerable<TestCaseData> ControlCharactersInTheRelayedEnvelope()
        {

            static TestCaseData Case(String MailFrom, String RcptTo, String What)
                => new TestCaseData(MailFrom, RcptTo).SetName($"No control character goes into a relayed MAIL or RCPT: {What}")
                                                     .SetProperty("Finding", "O-39");

            yield return Case("app@client.example",                         "you\r\nRCPT TO:<postmaster>\r\nNOOP <x@outbound.test",   "CR LF and a command in the local part of a recipient");
            yield return Case("app@client.example\r\nRCPT TO:<postmaster",  "you@outbound.test",                                      "CR LF and a command in the reverse-path");
            yield return Case("app@client.example",                         "you\nRCPT TO:<postmaster>\nNOOP <x@outbound.test",       "a bare LF in the local part of a recipient");
            yield return Case("app@client.example",                         "you\there@outbound.test",                                "an HT in the local part of a recipient");

        }


        [TestCaseSource(nameof(ControlCharactersInTheRelayedEnvelope))]
        [Description("RFC 5321 §4.1.2: \"Systems MUST NOT define mailboxes in such a way as to require the use in SMTP of non-ASCII characters (octets with the high order bit set to one) or ASCII \"control characters\" (decimal value 0-31 and 127). These characters MUST NOT be used in MAIL or RCPT commands or other commands that require mailbox names\"; §2.3.8: \"SMTP client implementations MUST NOT transmit these characters except when they are intended as line terminators\" - the relay sends an envelope address with CR, LF or another control character in no MAIL or RCPT, and the command the address carries as none of its own")]
        public async Task No_control_character_goes_into_a_relayed_MAIL_or_RCPT(String MailFrom, String RcptTo)
        {

            var (_, server, script) = await RelayEnvelope(MailFrom, RcptTo);
            await using var _ = server;

            var envelopeLines = server.Sessions.SelectMany(session => session.Received).Select(received => received.Line).
                                       Where (line => line.Latin1.StartsWith("MAIL", StringComparison.OrdinalIgnoreCase) ||
                                                      line.Latin1.StartsWith("RCPT", StringComparison.OrdinalIgnoreCase)).
                                       ToArray();

            Assert.Multiple(() => {
                Assert.That(envelopeLines.Where(line => line.Terminator != Core.RawSmtp.LineTerminator.CRLF ||
                                                        line.Latin1.Any(character => character < ' ' || character == '\x7F')).
                                          Select(line => line.ToString()),
                            Is.Empty, "a MAIL or RCPT with a control character in it, or not ended by CR LF" + Explain(server));
                Assert.That(script.Commands.Count(command => command.Line.StartsWith("RCPT", StringComparison.OrdinalIgnoreCase)),
                            Is.LessThanOrEqualTo(1), "one recipient was given, and no more may be named to the next hop" + Explain(server));
            });

        }


        [TestCase("app@client.example",   "first.last@outbound.test",   TestName = "A relayed envelope of plain mailboxes is sent as it is (a guard for O-39)")]
        [TestCase("a-b+c@client.example", "you@sub.outbound.test",      TestName = "A relayed envelope with atext specials and a subdomain is sent as it is (a guard for O-39)")]
        [Description("RFC 5321 §4.1.2: mailboxes without control characters go into the relay's MAIL and RCPT as they are")]
        [Property("Finding", "O-39")]
        public async Task A_relayed_envelope_without_control_characters_is_sent(String MailFrom, String RcptTo)
        {

            var (result, server, script) = await RelayEnvelope(MailFrom, RcptTo);
            await using var _ = server;

            var transaction = script.Transactions.SingleOrDefault();

            Assert.Multiple(() => {
                Assert.That(result.Status,                                   Is.EqualTo(SendStatus.Success),           Explain(server));
                Assert.That(PathOf(transaction?.MailFromLine),               Is.EqualTo(MailFrom),                     Explain(server));
                Assert.That(transaction?.RcptToLines.Select(l => PathOf(l)), Is.EqualTo(new[] { RcptTo }),             Explain(server));
            });

        }

        #endregion

    }

}
