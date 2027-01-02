using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What the relay writes into its log of what a next hop says.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        [TestCase("550 5.1.1 No \u001B[2J\u001B[1;1Hsuch user",  Category = TestCategories.KnownIssue, TestName = "A next hop writes no control sequence into the log: ESC in a reply")]
        [TestCase("550 5.1.1 No \rsuch user",                    Category = TestCategories.KnownIssue, TestName = "A next hop writes no control sequence into the log: a bare CR in a reply")]
        [TestCase("550 5.1.1 No such user",                                                         TestName = "A next hop writes no control sequence into the log: a reply as it is meant")]
        [Property("Finding", "O-72")]
        [Description("RFC 5321 §4.2: textstring = 1*(%d09 / %d32-126) - a reply has no control character but HT. No RFC says what a log makes of one that has: as it is, it clears the screen of the terminal the log is read in, or writes over the line before it")]
        public async Task A_next_hop_writes_no_control_sequence_into_the_log(String Reply)
        {

            await using var server = ScriptedSmtpServer.Start(new SmtpServerScript { RcptReply = _ => Reply });

            var dns     = new StubDnsClient().Answer("outbound.test", DNSResourceRecordTypes.A,
                                                     new A(DomainName.Parse("outbound.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), org.GraphDefined.Vanaheimr.Hermod.IPv4Address.Parse("127.0.0.1")));
            var log     = new CapturingLogger();
            var client  = new SMTPOutboundClient(WithMxPort(new SmtpOutboundConfig { LocalHostname = "relay.hermod.test" }, server.Port), null, dns, log);
            var result  = await SendWith(client, Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                                         Is.EqualTo(SendStatus.PermFail), log.ToString());
                Assert.That(log.Lines,                                             Has.Some.Contains("such user"),  "the refusal is in the log");
                Assert.That(log.Lines.Where(line => line.Any(Char.IsControl)),     Is.Empty,                        "entries with a control character in them");
            });

        }

    }

}
