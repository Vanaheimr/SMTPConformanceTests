using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests;

/// <summary>
/// RFC 5321 §4.5.3.2: the timer of the relay is for a command, not for each piece of its reply.
/// </summary>
public sealed partial class OutboundClientTests
{

    #region O-44: a reply that comes in pieces

    private static async Task<SendResult> RelayTo(SlowReplyScript Script, UInt32 TimeoutMs, ScriptedSmtpServer Server)
    {

        var config = new SmtpOutboundConfig {
                         LocalHostname               = "relay.hermod.test",
                         SmartHost                   = "127.0.0.1",
                         SmartHostPort               = org.GraphDefined.Vanaheimr.Hermod.IPPort.Parse(Server.Port),
                         ConnectTimeoutMs            = 3_000,
                         ReadTimeoutMs               = TimeoutMs,
                         WriteTimeoutMs              = 3_000,
                         DataTerminationTimeoutMs    = TimeoutMs
                     };

        var sender = new MailSender(new CapturingMailQueue(), new CapturingLogger(),
                                    new SMTPOutboundClient(config, null, new StubDnsClient(), new CapturingLogger()));

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(60));

        return (await sender.SendDirectAsync(Envelope([ "you@outbound.test" ]), cts.Token)).Single().Result;

    }


    // A timer of 2 seconds, and a reply that takes 8: a piece every half a second.
    [TestCase(ReplyTo.Connection, false,  TestName = "The_timer_of_the_relay_is_for_the_command(the greeting, a line at a time)",      Category = TestCategories.KnownIssue)]
    [TestCase(ReplyTo.Ehlo,       false,  TestName = "The_timer_of_the_relay_is_for_the_command(EHLO, a line at a time)",              Category = TestCategories.KnownIssue)]
    [TestCase(ReplyTo.Mail,       false,  TestName = "The_timer_of_the_relay_is_for_the_command(MAIL, a line at a time)",              Category = TestCategories.KnownIssue)]
    [TestCase(ReplyTo.Mail,       true,   TestName = "The_timer_of_the_relay_is_for_the_command(MAIL, an octet at a time)",            Category = TestCategories.KnownIssue)]
    [TestCase(ReplyTo.EndOfData,  false,  TestName = "The_timer_of_the_relay_is_for_the_command(the end of data, a line at a time)",   Category = TestCategories.KnownIssue)]
    [Description("RFC 5321 §4.5.3.2: \"An SMTP client MUST provide a timeout mechanism. It MUST use per-command timeouts rather than somehow trying to time the entire mail transaction\" - and \"To implement this, a timer is set for each SMTP command and for each buffer of the data transfer\". A next hop that has not completed its reply when the timer of the command is over has not answered in time, however many pieces of the reply have come: the relay gives up and tries again later")]
    [Property("Finding", "O-44")]
    public async Task The_timer_of_the_relay_is_for_the_command(ReplyTo Slow, Boolean Octets)
    {

        var script = new SlowReplyScript { Slow = Slow, Octets = Octets };
        await using var server = ScriptedSmtpServer.Start(script.RunAsync);

        var result = await RelayTo(script, 2_000, server);

        Assert.That(result.Status, Is.EqualTo(SendStatus.TempFail), $"a reply that took 8 s, a timer of 2 s: {result.ResponseCode} {result.ResponseText}" + Explain(server));

    }


    [TestCase(ReplyTo.Ehlo,       false,  TestName = "The_relay_reads_a_reply_that_comes_in_pieces_in_time(EHLO, a line at a time)")]
    [TestCase(ReplyTo.Mail,       true,   TestName = "The_relay_reads_a_reply_that_comes_in_pieces_in_time(MAIL, an octet at a time)")]
    [TestCase(ReplyTo.EndOfData,  false,  TestName = "The_relay_reads_a_reply_that_comes_in_pieces_in_time(the end of data, a line at a time)")]
    [Description("RFC 5321 §4.2.1: a reply may have several lines - complete before the timer is over, it is the reply, in however many pieces it came (a guard for O-44)")]
    [Property("Finding", "O-44")]
    public async Task The_relay_reads_a_reply_that_comes_in_pieces_in_time(ReplyTo Slow, Boolean Octets)
    {

        var script = new SlowReplyScript { Slow = Slow, Octets = Octets, Pause = TimeSpan.FromMilliseconds(50) };
        await using var server = ScriptedSmtpServer.Start(script.RunAsync);

        var result = await RelayTo(script, 20_000, server);

        Assert.Multiple(() => {
            Assert.That(result.Status,    Is.EqualTo(SendStatus.Success),  $"{result.ResponseCode} {result.ResponseText}" + Explain(server));
            Assert.That(script.Messages,  Is.EqualTo(1),                   Explain(server));
        });

    }

    #endregion

}
