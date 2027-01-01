using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class OutboundClientTests
    {

        #region O-53: the retries of one destination do not wait for those of another

        /// <summary>
        /// A queue on disk with so many messages for one destination, and after them one for another:
        /// all of them deferred, and all of them due. The queue is looked through once, by a processor
        /// that sends one message a minute to a destination - its default.
        /// </summary>
        /// <returns>How many messages for each of the two destinations the next hop was given.</returns>
        private static async Task<(Int32 Busy, Int32 Other, String Explanation)> RetryOnce(Int32 Backlog)
        {

            var directory = Directory.CreateTempSubdirectory("smtp-conformance-backlog-").FullName;

            try
            {

                var logger  = new CapturingLogger();
                var mails   = new List<QueuedMail>();

                var queuing = Stopwatch.StartNew();

                // Queued, tried once and deferred - and then the relay was started anew.
                using (var before = new FileMailQueue(directory, logger))
                {

                    for (var i = 0; i <= Backlog; i++)
                        mails.Add((await before.GetByIdAsync(
                                       (await new MailSender(before, logger).SendAsync(Envelope([ i < Backlog ? $"user{i}@busy.test" : "user@other.test" ]))).Single()
                                   ))!);

                    // None may be due before the relay has started: on a machine that is busy, writing
                    // them once more and reading them takes longer than three seconds.
                    var first = DateTimeOffset.UtcNow.AddSeconds(3) + 3 * queuing.Elapsed;

                    for (var i = 0; i <= Backlog; i++)
                    {
                        mails[i].Status      = QueueItemStatus.Deferred;
                        mails[i].RetryCount  = 1;
                        mails[i].NextRetry   = first.AddMilliseconds(i);
                        await before.UpdateAsync(mails[i]);
                    }

                }

                var script              = new SmtpServerScript();
                await using var nextHop = ScriptedSmtpServer.Start(script);
                using var queue         = new FileMailQueue(directory, logger);

                var processor = new QueueProcessor(queue, ClientFor(nextHop), new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger),
                                                   new QueueProcessorConfig { SendDelayNotifications = false }, logger);
                await processor.StartAsync();

                try
                {

                    // Nobody is told of a message that is not due yet: the retry check has to find them.
                    var wait = mails[^1].NextRetry.AddMilliseconds(500) - DateTimeOffset.UtcNow;
                    if (wait > TimeSpan.Zero)
                        await Task.Delay(wait);

                    Assert.That(nextHop.Sessions, Is.Empty, "no message is tried before it is due" + Explain(nextHop));

                    queue.SignalRetryCheck();

                    var started = Stopwatch.StartNew();
                    while (started.Elapsed < TimeSpan.FromSeconds(5) && !Recipients(script).Any(to => to.Contains("@other.test")))
                        await Task.Delay(50);

                    await nextHop.WhenIdleAsync();

                }
                finally
                {
                    await processor.StopAsync();
                    await processor.DisposeAsync();
                }

                var recipients = Recipients(script);

                return (recipients.Count(to => to.Contains("@busy.test")),
                        recipients.Count(to => to.Contains("@other.test")),
                        Explain(nextHop));

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        private static String[] Recipients(SmtpServerScript Script)
            => [ .. CommandLines(Script).Where(line => line.StartsWith("RCPT TO:", StringComparison.OrdinalIgnoreCase)) ];


        [TestCase( 5,                                       TestName = "A message that is due is retried beside a backlog for another destination: 5 messages")]
        [TestCase(40,                                       TestName = "A message that is due is retried beside a backlog for another destination: 40 messages")]
        [TestCase(60,                                       TestName = "A message that is due is retried beside a backlog for another destination: 60 messages")]
        [Property("Finding", "O-53")]
        [Description("RFC 5321 §4.5.4.1: \"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender\" - also when more messages than one look at the queue takes are due for a destination that is sent one a minute")]
        public async Task A_backlog_for_one_destination_does_not_keep_another_from_its_retry(Int32 Backlog)
        {

            var (busy, other, explanation) = await RetryOnce(Backlog);

            Assert.Multiple(() => {
                Assert.That(other, Is.EqualTo(1), "the message for the other destination is retried" + explanation);
                Assert.That(busy,  Is.EqualTo(1), "the destination with the backlog is sent one message a minute" + explanation);
            });

        }

        #endregion

    }

}
