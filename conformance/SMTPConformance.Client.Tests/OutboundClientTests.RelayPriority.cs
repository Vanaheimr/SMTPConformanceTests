using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 6710 §4.2, §4.3, §5: the MT-PRIORITY parameter on the MAIL command with which Hermod relays
    /// a message. The message is received by a Hermod server, queued for relay, and handed by the
    /// QueueProcessor to a scripted next hop that announces MT-PRIORITY - or does not.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Q-8: the priority on the MAIL command of a relayed message

        private static SmtpServerScript NextHopScript(Boolean MtPriority)
            => new() { Extensions = MtPriority ? [ "PIPELINING", "SIZE 10485760", "8BITMIME", "ENHANCEDSTATUSCODES", "MT-PRIORITY" ]
                                               : [ "PIPELINING", "SIZE 10485760", "8BITMIME", "ENHANCEDSTATUSCODES" ] };

        /// <summary>
        /// The MAIL line of the first transaction the next hop saw, if any.
        /// </summary>
        private static String? FirstMailFromOf(SmtpServerScript Script)
        {
            lock (Script.Transactions)
                return Script.Transactions.FirstOrDefault()?.MailFromLine;
        }

        /// <summary>
        /// The values of the MT-PRIORITY parameters on a MAIL line, in their order.
        /// </summary>
        private static String[] MtPrioritiesOn(String? MailFromLine)
            => MailFromLine is null
                   ? []
                   : [.. Regex.Matches(MailFromLine[(MailFromLine.LastIndexOf('>') + 1)..], @"(?:^|\s)MT-PRIORITY=(\S*)", RegexOptions.IgnoreCase).
                               Select(match => match.Groups[1].Value)];


        public static IEnumerable<TestCaseData> PrioritiesRelayed()
        {

            yield return new TestCaseData("MAIL FROM:<app@client.example> MT-PRIORITY=0",  null,       "0").
                             SetName("A message sent with MT-PRIORITY=0 is relayed with MT-PRIORITY=0").SetProperty("Finding", "Q-8");

            yield return new TestCaseData("MAIL FROM:<app@client.example> MT-PRIORITY=5",  null,       "0").
                             SetName("A message whose MT-PRIORITY=5 the server lowered to 0 is relayed with MT-PRIORITY=0").SetProperty("Finding", "Q-8");

            yield return new TestCaseData("MAIL FROM:<app@client.example>",                null,       "0").
                             SetName("A message sent without MT-PRIORITY, of priority 0 by default, is relayed with MT-PRIORITY=0").SetProperty("Finding", "Q-8");

            yield return new TestCaseData("MAIL FROM:<app@client.example> MT-PRIORITY=-3", null,       "-3").
                             SetName("A message sent with MT-PRIORITY=-3 is relayed with MT-PRIORITY=-3 (a guard for Q-8)").SetProperty("Finding", "Q-8");

            yield return new TestCaseData("MAIL FROM:<app@client.example>",                (SByte?) 4, "4").
                             SetName("A message of priority 4, as a client that signed in may ask for, is relayed with MT-PRIORITY=4 (a guard for Q-8)").SetProperty("Finding", "Q-8");

        }


        [TestCaseSource(nameof(PrioritiesRelayed))]
        [Description("RFC 6710 §4.2: \"An MT-PRIORITY parameter with the value determined by the procedure from Section 4.1 MUST appear in the MAIL FROM command issued when the message is relayed to an MTA/MDA (Mail Delivery Agent) that also supports the MT-PRIORITY extension\"; §4.1: \"By default, each message has priority 0\"; §5: \"the SMTP server MUST communicate the priority value as determined in Section 4.1\" - one MT-PRIORITY, with the priority of the message, on the MAIL command to a next hop that announces the extension")]
        public async Task The_MAIL_command_of_a_relayed_message_carries_its_priority(String MailFrom, SByte? Priority, String Expected)
        {

            var script = NextHopScript(MtPriority: true);
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run      = await RelayThroughHermod(nextHop, MailFrom, [ "RCPT TO:<you@outbound.test>" ],
                                                    BeforeDelivery: Priority is { } priority ? WithPriority(priority) : null);
            var mailFrom = FirstMailFromOf(script);

            Assume.That(mailFrom, Is.Not.Null, "the next hop got a MAIL command" + run.Explain(nextHop));

            Assert.That(MtPrioritiesOn(mailFrom), Is.EqualTo(new[] { Expected }), mailFrom + run.Explain(nextHop));

        }

        [Test(Description = "RFC 6710 §4.3: to a server that does not support the extension, \"The MTA relays the message without including the MT-PRIORITY parameter in the MAIL FROM command\"")]
        [Property("Finding", "Q-8")]
        public async Task A_message_is_relayed_without_MT_PRIORITY_to_a_next_hop_that_does_not_announce_it()
        {

            var script = NextHopScript(MtPriority: false);
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run      = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example> MT-PRIORITY=-3", [ "RCPT TO:<you@outbound.test>" ]);
            var mailFrom = FirstMailFromOf(script);

            Assume.That(mailFrom, Is.Not.Null, "the next hop got a MAIL command" + run.Explain(nextHop));

            Assert.That(MtPrioritiesOn(mailFrom), Is.Empty, mailFrom + run.Explain(nextHop));

        }

        #endregion

    }

}
