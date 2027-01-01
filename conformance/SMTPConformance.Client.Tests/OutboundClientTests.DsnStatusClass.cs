using System.Diagnostics;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The class of the Status field in a report of failure. RFC 3463 §3.1: "2.XXX.XXX Success. Success specifies
    /// that the DSN is reporting a positive delivery action".
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region D-28: a failure with the status of a success

        private static async Task<(String Report, String Explanation)> ReportAfter(SmtpServerScript Script)
        {

            await using var server = ScriptedSmtpServer.Start(Script);

            var queue     = new CapturingMailQueue();
            var logger    = new CapturingLogger();
            var bounces   = new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger);
            var processor = new QueueProcessor(queue, ClientFor(server), bounces, NoRateLimit() with { MaxRetries = 1 }, logger);

            await processor.StartAsync();
            await new MailSender(queue, logger).SendAsync(Envelope([ "there@outbound.test" ]));

            QueuedMail? Report()
                => queue.Queued.FirstOrDefault(mail => mail.EnvelopeFrom.Length == 0 && mail.EnvelopeTo.Contains("app@client.example"));

            var waiting = Stopwatch.StartNew();
            while (waiting.Elapsed < TimeSpan.FromSeconds(10) && Report() is null)
                await Task.Delay(50);

            await processor.StopAsync();
            await processor.DisposeAsync();
            await server.WhenIdleAsync();

            return (Report()?.MessageContent ?? "", $"{logger}{Explain(server)}");

        }


        [TestCase("250 2.0.0 Ok",  TestName = "A failure has no status of a success: DATA answered with 250 2.0.0")]
        [TestCase("250 Ok",        TestName = "A failure has no status of a success: DATA answered with 250")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "D-28")]
        [Description("RFC 3463 §3.1, 2.XXX.XXX: \"Success specifies that the DSN is reporting a positive delivery action\"; RFC 3464 §2.3.3: \"failed\" indicates that the message could not be delivered to the recipient - a next hop that answers DATA with 250, where RFC 5321 §4.3.2 has 354, has not taken the message, and the report of that says so in both fields")]
        public async Task A_failure_has_no_status_of_a_success(String DataReply)
        {

            var (report, explanation) = await ReportAfter(new SmtpServerScript { DataReply = DataReply });

            Assert.That(report, Does.Contain("Action: failed"), explanation);
            Assert.That(Regex.Match(report, @"^Status: (\S+)", RegexOptions.Multiline).Groups[1].Value, Does.StartWith("4.").Or.StartWith("5."), explanation);

        }


        [TestCase("554 5.6.0 No",  "5.6.0",  TestName = "A failure has the status the next hop gave: 554 5.6.0 (a guard for D-28)")]
        [TestCase("451 Later",     "4.0.0",  TestName = "A failure has the class of the reply: 451 (a guard for D-28)")]
        [Property("Finding", "D-28")]
        [Description("RFC 3464 §2.3.4, RFC 3463 §3.1: the status of a refusal is its own, or of its class")]
        public async Task A_failure_has_the_status_of_the_refusal(String DataReply, String Status)
        {

            var (report, explanation) = await ReportAfter(new SmtpServerScript { DataReply = DataReply });

            Assert.That(report, Does.Contain($"Status: {Status}"), explanation);

        }

        #endregion

    }

}
