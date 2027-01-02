using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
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


        [TestCase( 5, TestName = "A message that is due is retried beside a backlog for another destination: 5 messages")]
        [TestCase(40, TestName = "A message that is due is retried beside a backlog for another destination: 40 messages")]
        [TestCase(60, TestName = "A message that is due is retried beside a backlog for another destination: 60 messages")]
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

        #region O-65: a look at the queue, and what it holds in memory

        [TestCase(150)]
        [TestCase(5)]
        [NonParallelizable]
        [Property("Finding", "O-65")]
        [Description("RFC 5321 §4.5.4.1: \"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender\" - no RFC says how much memory that may take. But a queue is on disk because it may be larger than the memory: 150 messages of a megabyte that are due for one destination, which is sent one a minute, are not all read into memory to send one of them")]
        public async Task A_look_at_the_queue_does_not_hold_every_message_in_memory(Int32 Backlog)
        {

            const Int64 Megabyte  = 1024 * 1024;
            const Int64 MostHeld  = 100  * Megabyte;

            var directory = Directory.CreateTempSubdirectory("smtp-conformance-memory-").FullName;

            try
            {

                var logger   = new CapturingLogger();
                var message  = "From: app@client.example\r\nSubject: large\r\n\r\n" + String.Concat(Enumerable.Repeat(new String('x', 62) + "\r\n", (Int32) (Megabyte / 64)));

                using (var before = new FileMailQueue(directory, logger))
                {
                    for (var i = 0; i < Backlog; i++)
                    {
                        var id    = (await new MailSender(before, logger).SendAsync("app@client.example", [ $"user{i}@busy.test" ], message)).Single();
                        var mail  = (await before.GetByIdAsync(id))!;
                        mail.Status      = QueueItemStatus.Deferred;
                        mail.RetryCount  = 1;
                        mail.NextRetry   = DateTimeOffset.UtcNow.AddHours(1);
                        await before.UpdateAsync(mail);
                    }
                }

                // The hour is over: set in the files, as none may be due when the queue is opened.
                var script              = new SmtpServerScript();
                await using var nextHop = ScriptedSmtpServer.Start(script);
                using var queue         = new FileMailQueue(directory, logger);

                var processor = new QueueProcessor(queue, ClientFor(nextHop), new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger),
                                                   new QueueProcessorConfig { SendDelayNotifications = false }, logger);

                foreach (var waiting in await queue.GetWaitingAsync(Int32.MaxValue))
                {
                    waiting.NextRetry = DateTimeOffset.UtcNow.AddSeconds(-1);
                    await queue.UpdateAsync(waiting);
                }

                await processor.StartAsync();

                Int64 held = 0;

                try
                {

                    var atRest   = GC.GetTotalMemory(forceFullCollection: true);
                    var started  = Stopwatch.StartNew();

                    queue.SignalRetryCheck();

                    while (started.Elapsed < TimeSpan.FromSeconds(30) && Recipients(script).Length == 0 && held < MostHeld)
                    {
                        await Task.Delay(100);
                        held = Math.Max(held, GC.GetTotalMemory(forceFullCollection: true) - atRest);
                    }

                    await nextHop.WhenIdleAsync();

                }
                finally
                {
                    await processor.StopAsync();
                    await processor.DisposeAsync();
                }

                Assert.That(held,                Is.LessThan(MostHeld),    $"octets held to send one message of {Backlog}");
                Assert.That(Recipients(script),  Has.Length.EqualTo(1),    "the destination with the backlog is sent one message a minute" + Explain(nextHop));

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        #endregion

        #region O-70: a queue that is opened, and what it holds in memory

        [TestCase(150)]
        [TestCase(5)]
        [NonParallelizable]
        [Property("Finding", "O-70")]
        [Description("RFC 5321 §4.5.4.1: \"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender\" - no RFC says how much memory that may take. But a server that was down for a day has a queue that is due as a whole when it is started again: 150 messages of a megabyte are not all read into memory to deliver them one after the other - with a queue larger than the memory the server would not start at all")]
        public async Task A_queue_that_is_opened_does_not_hold_every_message_in_memory(Int32 Backlog)
        {

            const Int64 Megabyte  = 1024 * 1024;
            const Int64 MostHeld  = 100  * Megabyte;

            var directory = Directory.CreateTempSubdirectory("smtp-conformance-memory-").FullName;

            try
            {

                var logger   = new CapturingLogger();
                var message  = "From: app@client.example\r\nSubject: large\r\n\r\n" + String.Concat(Enumerable.Repeat(new String('x', 62) + "\r\n", (Int32) (Megabyte / 64)));

                using (var before = new FileMailQueue(directory, logger))
                {
                    for (var i = 0; i < Backlog; i++)
                    {
                        await new MailSender(before, logger).SendAsync("app@client.example", [ $"user{i}@busy.test" ], message);
                        // Nobody delivers here: what was queued is taken out of the memory again.
                        before.NewMailReader.TryRead(out _);
                    }
                }

                var atRest       = GC.GetTotalMemory(forceFullCollection: true);
                using var queue  = new FileMailQueue(directory, logger);
                var held         = GC.GetTotalMemory(forceFullCollection: true) - atRest;
                var found        = new HashSet<String>();

                // And none of them is forgotten for it: whoever delivers is told of each, or to look
                // at what is due.
                while (queue.NewMailReader.TryRead(out var mail))
                    found.Add(mail.Id);

                if (queue.RetryCheckReader.TryRead(out _))
                    found.UnionWith((await queue.GetDueAsync()).Select(due => due.Id));

                Assert.Multiple(() => {
                    Assert.That(found,             Has.Count.EqualTo(Backlog));
                    Assert.That(held / Megabyte,   Is.LessThan(MostHeld / Megabyte), $"megabytes held of a queue of {Backlog}");
                });

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        [TestCase(150)]
        [TestCase(5)]
        [NonParallelizable]
        [Property("Finding", "O-70")]
        [Description("No RFC says how much memory a queue may take. Each message that is queued is kept in memory besides, until somebody takes it to deliver it: 150 messages of a megabyte, sent at once and slowly delivered, are on the disk, and all of them in memory as well")]
        public async Task Messages_that_are_queued_are_not_all_kept_in_memory(Int32 Messages)
        {

            const Int64 Megabyte  = 1024 * 1024;
            const Int64 MostHeld  = 100  * Megabyte;

            var directory = Directory.CreateTempSubdirectory("smtp-conformance-memory-").FullName;

            try
            {

                var logger       = new CapturingLogger();
                var message      = "From: app@client.example\r\nSubject: large\r\n\r\n" + String.Concat(Enumerable.Repeat(new String('x', 62) + "\r\n", (Int32) (Megabyte / 64)));
                using var queue  = new FileMailQueue(directory, logger);

                // Each a message of its own, as from so many clients.
                async Task SendAsync(Int32 Number)
                {
                    for (var i = 0; i < Number; i++)
                        await new MailSender(queue, logger).SendAsync("app@client.example", [ $"user{i}@busy.test" ], message + $"{i}\r\n");
                }

                // What .NET keeps of the buffers a large message was written with is some 100 megabytes,
                // for a few messages as for many, and is not what the queue holds: it is there before.
                await SendAsync(10);

                while (queue.NewMailReader.TryRead(out var taken))
                    await queue.RemoveAsync(taken.Id);

                while (queue.RetryCheckReader.TryRead(out _))
                    foreach (var due in await queue.GetDueAsync())
                        await queue.RemoveAsync(due.Id);

                var atRest       = GC.GetTotalMemory(forceFullCollection: true);

                await SendAsync(Messages);

                var held         = GC.GetTotalMemory(forceFullCollection: true) - atRest;
                var found        = new HashSet<String>();

                while (queue.NewMailReader.TryRead(out var mail))
                    found.Add(mail.Id);

                if (queue.RetryCheckReader.TryRead(out _))
                    found.UnionWith((await queue.GetDueAsync()).Select(due => due.Id));

                Assert.Multiple(() => {
                    Assert.That(found,             Has.Count.EqualTo(Messages), "whoever delivers is told of each, or to look at what is due");
                    Assert.That(held / Megabyte,   Is.LessThan(MostHeld / Megabyte), $"megabytes held of {Messages} queued messages");
                });

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

        #endregion

    }

}
