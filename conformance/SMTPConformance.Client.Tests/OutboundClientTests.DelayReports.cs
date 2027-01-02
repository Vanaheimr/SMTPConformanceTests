using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class OutboundClientTests
    {

        #region O-55: a delay is reported once

        /// <summary>
        /// A message the next hop refuses for now, tried so often by a relay that reports a delay after
        /// the first attempt - and that is started anew, on the same queue, before each attempt or not.
        /// </summary>
        /// <returns>How many reports of a delay went to the sender, and how often the message was tried.</returns>
        private static async Task<(Int32 Reports, Int32 Attempts, String Explanation)> DelayedFor(Int32 Attempts, Boolean StartedAnew)
        {

            var directory = Directory.CreateTempSubdirectory("smtp-conformance-delay-").FullName;

            try
            {

                var logger              = new CapturingLogger();
                var script              = new SmtpServerScript { RcptReply = rcpt => rcpt.Contains("busy@") ? "450 4.2.1 Mailbox busy, try again later" : "250 2.1.5 Ok" };
                await using var nextHop = ScriptedSmtpServer.Start(script);
                var config              = NoRateLimit() with { SendDelayNotifications = true, DelayNotificationAfter = TimeSpan.Zero, RetryIntervals = [ TimeSpan.FromMilliseconds(1) ] };

                Int32 TriedFor(String Recipient)
                    => CommandLines(script).Count(line => line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase) && line.Contains(Recipient));

                FileMailQueue?   queue      = null;
                QueueProcessor?  processor  = null;

                async Task Stop()
                {
                    if (processor is not null)
                    {
                        await processor.StopAsync();
                        await processor.DisposeAsync();
                    }
                    queue?.Dispose();
                }

                try
                {

                    for (var attempt = 1; attempt <= Attempts; attempt++)
                    {

                        if (queue is null || StartedAnew)
                        {
                            await Stop();
                            queue      = new FileMailQueue(directory, logger);
                            processor  = new QueueProcessor(queue, ClientFor(nextHop), new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger), config, logger);
                            await processor.StartAsync();
                        }

                        if (attempt == 1)
                            await new MailSender(queue, logger).SendAsync(Envelope([ "busy@outbound.test" ]));

                        // A look at the queue passes over a message whose last attempt is not written yet,
                        // and the next one is the relay's own, much later: it is asked for again.
                        var started = Stopwatch.StartNew();
                        while (started.Elapsed < TimeSpan.FromSeconds(10) && TriedFor("busy@") < attempt)
                        {
                            if (attempt > 1)
                                queue.SignalRetryCheck();
                            await Task.Delay(50);
                        }

                        // The outcome is written, and a report that follows it is sent.
                        await Task.Delay(750);
                        await nextHop.WhenIdleAsync();

                    }

                }
                finally
                {
                    await Stop();
                }

                return (script.Transactions.Count(mail => mail.DataLines.Any(line => line.Latin1.StartsWith("Action: delayed", StringComparison.Ordinal))), TriedFor("busy@"), Explain(nextHop));

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }


        [TestCase(true,  TestName = "A delay is reported once: the relay is started anew before each attempt")]
        [TestCase(false, TestName = "A delay is reported once: the relay keeps running")]
        [Property("Finding", "O-55")]
        [Description("RFC 3461 §5.2.5: an MTA that cannot deliver a message \"for an extended length of time (to be determined by the MTA)\" \"MAY issue a \"delayed\" DSN for those recipients\" - one, when that time is over. That it is one only is no requirement; the relay keeps to it as long as it runs")]
        public async Task A_delay_is_reported_once(Boolean StartedAnew)
        {

            var (reports, attempts, explanation) = await DelayedFor(Attempts: 3, StartedAnew);

            Assert.Multiple(() => {
                Assert.That(attempts, Is.GreaterThanOrEqualTo(3),  "the message is tried three times" + explanation);
                Assert.That(reports,  Is.EqualTo(1),               "its sender is told of the delay once" + explanation);
            });

        }

        #endregion

    }

}
