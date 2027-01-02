using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The relay ends in the middle of its work - the host crashes, or an operator stops it: RFC 5321
    /// §6.1, a server that has said 250 "MUST NOT lose the message for frivolous reasons, such as
    /// because the host later crashes", and a failure after that is reported to the sender. What
    /// follows an attempt - noting how it went, queueing again those refused for now, queueing the
    /// reports - is several writes to the disk; between any two of them the relay may end.
    /// </summary>
    /// <remarks>
    /// FileMailQueueTests has what a crash does to the queue's own files. Here the queue is written
    /// by the QueueProcessor: after every write the directory is copied, which is what a crash at
    /// that moment leaves, and each copy is opened as a restart would open it.
    /// </remarks>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// A file queue that keeps what the disk held after each write, and has the relay stopped
        /// after the first write that ends a message, when told to. It hands out only the messages
        /// the test offers: a report stays where it was queued.
        /// </summary>
        private sealed class InterruptedQueue(String Path, ILogger Logger) : IMailQueue, IDisposable
        {

            private readonly FileMailQueue        inner     = new (System.IO.Path.Combine(Path, "live"), Logger);
            private readonly Channel<QueuedMail>  offered   = Channel.CreateUnbounded<QueuedMail>();
            private readonly Channel<Boolean>     retries   = Channel.CreateUnbounded<Boolean>();
            private readonly SemaphoreSlim        writing   = new (1, 1);
            private          Int64                lastWrite = Stopwatch.GetTimestamp();

            /// <summary>
            /// The directories a crash would have left, and after which write.
            /// </summary>
            public ConcurrentQueue<(String Directory, String After)>  Crashes  { get; } = new();

            /// <summary>
            /// Called once, after the write that notes a message as delivered or failed.
            /// </summary>
            public Action?  WhenDone  { get; set; }

            /// <summary>
            /// The status each message was last written with. On Windows an entry cannot be replaced
            /// while somebody reads it, so the test does not ask the files while the relay is at work.
            /// </summary>
            public ConcurrentDictionary<String, QueueItemStatus>  Written  { get; } = new();

            public String   Live
                => System.IO.Path.Combine(Path, "live");

            public TimeSpan Quiet
                => Stopwatch.GetElapsedTime(Interlocked.Read(ref lastWrite));

            public void Offer(QueuedMail Mail)
                => offered.Writer.TryWrite(Mail);

            private async Task WriteAsync(Func<Task> Write, String After, CancellationToken ct)
            {

                await writing.WaitAsync(ct);

                try
                {

                    await Write();

                    var copy = System.IO.Path.Combine(Path, $"crash-{Crashes.Count + 1}");

                    // But for the file that keeps the directory for one queue: with the process that
                    // has it open, its lock is gone.
                    foreach (var file in Directory.GetFiles(Live, "*", SearchOption.AllDirectories).Where(file => System.IO.Path.GetFileName(file) != ".lock"))
                    {
                        var target = System.IO.Path.Combine(copy, System.IO.Path.GetRelativePath(Live, file));
                        Directory.CreateDirectory(System.IO.Path.GetDirectoryName(target)!);
                        File.Copy(file, target);
                    }

                    Directory.CreateDirectory(copy);
                    Crashes.Enqueue((copy, After));

                }
                finally
                {
                    Interlocked.Exchange(ref lastWrite, Stopwatch.GetTimestamp());
                    writing.Release();
                }

            }

            public async Task EnqueueAsync(QueuedMail mail, CancellationToken ct = default)
            {
                await WriteAsync(() => inner.EnqueueAsync(mail, ct), $"{mail.Id} was queued for {String.Join(", ", mail.EnvelopeTo)}", ct);
                Written[mail.Id] = mail.Status;
            }

            public async Task UpdateAsync(QueuedMail mail, CancellationToken ct = default)
            {

                await WriteAsync(() => inner.UpdateAsync(mail, ct), $"{mail.Id} was noted as {mail.Status}", ct);
                Written[mail.Id] = mail.Status;

                if (mail.Status is QueueItemStatus.Delivered or QueueItemStatus.Failed)
                {
                    var whenDone = WhenDone;
                    WhenDone = null;
                    whenDone?.Invoke();
                }

            }

            public Task RemoveAsync(String id, CancellationToken ct = default)
                => WriteAsync(() => inner.RemoveAsync(id, ct), $"{id} was removed", ct);

            public Task<IReadOnlyList<QueuedMail>> GetPendingAsync(Int32 maxItems = 50, CancellationToken ct = default)
                => inner.GetPendingAsync(maxItems, ct);

            public Task<QueuedMail?> GetByIdAsync(String id, CancellationToken ct = default)
                => inner.GetByIdAsync(id, ct);

            public Task<Int32> GetQueueLengthAsync(CancellationToken ct = default)
                => inner.GetQueueLengthAsync(ct);

            public Task<IReadOnlyList<QueuedMail>> GetFailedAsync(Int32 maxItems = 100, CancellationToken ct = default)
                => inner.GetFailedAsync(maxItems, ct);

            public ChannelReader<QueuedMail> NewMailReader
                => offered.Reader;

            public void SignalRetryCheck() { }

            public ChannelReader<Boolean> RetryCheckReader
                => retries.Reader;

            public void Dispose()
                => inner.Dispose();

        }

        /// <summary>
        /// A message the relay has taken, how its attempt ends, and the recipients something is still
        /// owed for: the message, or a report on it.
        /// </summary>
        private sealed record InterruptedAttempt(Func<String, String>   RcptReply,
                                                 String[]               To,
                                                 String[]               Owed,
                                                 QueueProcessorConfig?  Config     = null,
                                                 DsnParameters?         Dsn        = null,
                                                 String[]?              Extensions = null,
                                                 Boolean                StoreFails = false,
                                                 Boolean                HeldBack   = false);

        private const           String    Here           = "here@outbound.test";
        private const           String    Gone           = "gone@outbound.test";
        private const           String    GoneToo        = "gone-too@outbound.test";
        private const           String    Later          = "later@outbound.test";
        private static readonly String[]  WithoutDsn     = [ "PIPELINING", "SIZE 10485760", "8BITMIME", "ENHANCEDSTATUSCODES" ];

        private static String ByName(String Recipient)
            => Recipient.StartsWith("gone")  ? "550 5.1.1 No such user"
             : Recipient.StartsWith("later") ? "450 4.2.1 Mailbox busy"
             :                                 "250 2.1.5 Ok";

        /// <summary>
        /// Have the relay try the message once, stopping it at the first message that is done if
        /// <paramref name="Stop"/> says so, and return what a crash after each write - or that stop -
        /// leaves on the disk.
        /// </summary>
        private static async Task<(IReadOnlyList<(String Directory, String After)> Left, String Marker, String Explanation)> Interrupt(String              Directory,
                                                                                                                                     InterruptedAttempt  Attempt,
                                                                                                                                     Boolean             Stop)
        {

            var logger  = new CapturingLogger();
            var storage = new CapturingMailStorage { FailFor = Attempt.StoreFails ? "Subject:" : null };
            var script  = new SmtpServerScript {
                              Greeting   = Attempt.HeldBack ? "421 4.3.2 Service not available" : "220 scripted.test ESMTP ready",
                              Extensions = Attempt.Extensions ?? new SmtpServerScript().Extensions,
                              RcptReply  = Attempt.RcptReply
                          };

            await using var nextHop = ScriptedSmtpServer.Start(script);
            using var queue         = new InterruptedQueue(Directory, logger);

            var processor = new QueueProcessor(queue, ClientFor(nextHop), new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, queue, logger),
                                               Attempt.Config ?? NoRateLimit(), logger) {
                                LocalDelivery = new LocalDelivery(domain => domain.Equals(LocalDomain, StringComparison.OrdinalIgnoreCase), storage)
                            };

            async Task<QueuedMail> Queue(String Marker)
            {
                var id = (await new MailSender(queue, logger).SendAsync("app@client.example", Attempt.To, LocalMessage(Marker), Attempt.Dsn)).Single();
                return (await queue.GetByIdAsync(id))!;
            }

            // The attempt is over, and what follows it is written: nothing more for a while.
            async Task WhenTried(QueuedMail Mail)
            {

                var started = Stopwatch.StartNew();
                while (started.Elapsed < TimeSpan.FromSeconds(10) &&
                       queue.Written[Mail.Id] is QueueItemStatus.Pending or QueueItemStatus.Processing)
                    await Task.Delay(50);

                var deadline = Stopwatch.StartNew();
                while (deadline.Elapsed < TimeSpan.FromSeconds(15) && queue.Quiet < TimeSpan.FromMilliseconds(750))
                    await Task.Delay(50);
            }

            // The destination fails at another message first: the one asked about is not even tried.
            if (Attempt.HeldBack)
            {
                await processor.StartAsync();
                var first = await Queue("the first");
                queue.Offer(first);
                await WhenTried(first);
            }

            var marker  = $"marker-{Guid.NewGuid():N}";
            var mail    = await Queue(marker);
            var before  = queue.Crashes.Count - 1;

            if (Attempt.HeldBack)
                await Task.Delay(Attempt.Config!.GiveUpAfter);

            Task? stopping = null;
            if (Stop)
                queue.WhenDone = () => stopping = processor.StopAsync();

            await processor.StartAsync();
            queue.Offer(mail);

            await WhenTried(mail);

            if (stopping is not null)
                await stopping;

            await processor.StopAsync();
            await processor.DisposeAsync();
            await nextHop.WhenIdleAsync();

            var explanation = $"\n--- writes ---\n{String.Join("\n", queue.Crashes.Select((crash, i) => $"{i + 1}: {crash.After}"))}\n--- log ---\n{logger}{Explain(nextHop)}";

            Assume.That((await queue.GetByIdAsync(mail.Id))?.Status, Is.Not.Null.And.Not.EqualTo(QueueItemStatus.Processing), "the attempt is over" + explanation);
            Assume.That(!Stop || stopping is not null,                                                          "the relay was stopped as the message was done" + explanation);

            return (Stop
                        ? [ (queue.Live, "the relay was stopped") ]
                        : [.. queue.Crashes.Skip(before)],
                    marker,
                    explanation);

        }

        /// <summary>
        /// The recipients something is owed for that the queue, opened again, knows nothing of: no
        /// message waits for them, and no report on them for the sender.
        /// </summary>
        private static async Task<String[]> Forgotten(String Directory, String Marker, String[] Owed)
        {

            using var reopened = new FileMailQueue(Directory, new CapturingLogger());
            var waiting        = (await reopened.GetWaitingAsync()).Where(mail => mail.MessageContent.Contains(Marker)).ToArray();

            return [.. Owed.Where(recipient => !waiting.Any(mail => mail.EnvelopeFrom.Length > 0
                                                                        ? mail.EnvelopeTo.Contains(recipient)
                                                                        : mail.EnvelopeTo.Contains("app@client.example") &&
                                                                          mail.MessageContent.Contains($"Final-Recipient: rfc822; {recipient}\r\n"))) ];

        }

        private static async Task AssertNobodyIsForgotten(InterruptedAttempt Attempt, Boolean Stop)
        {

            var directory = Directory.CreateTempSubdirectory("smtp-conformance-interrupted-").FullName;

            try
            {

                var (left, marker, explanation) = await Interrupt(directory, Attempt, Stop);
                var forgotten                   = new List<String>();

                foreach (var (path, after) in left)
                    forgotten.AddRange((await Forgotten(path, marker, Attempt.Owed)).Select(recipient => $"{recipient}, after {after}"));

                Assert.That(forgotten, Is.Empty, "neither the message nor a report is left for" + explanation);

            }
            finally
            {
                try { Directory.Delete(directory, recursive: true); } catch { }
            }

        }

        private static TestCaseData Interrupted(String Name, String Finding, Boolean Stop, Func<InterruptedAttempt> Attempt)
            => new TestCaseData(Attempt, Stop).SetName($"{(Stop ? "The relay is stopped" : "The host crashes")} after an attempt: {Name}")
                                              .SetProperty("Finding", Finding);

        #endregion


        #region O-41: a recipient refused for now is not lost

        public static IEnumerable<TestCaseData> InterruptedRetries()
        {

            yield return Interrupted("one recipient accepted, one refused for now", "O-41", false,
                                     () => new (ByName, [ Here, Later ], [ Later ]));

            yield return Interrupted("one recipient refused for good, one for now", "O-41", false,
                                     () => new (ByName, [ Gone, Later ], [ Later ]));

            yield return Interrupted("one recipient accepted, one refused for now", "O-41", true,
                                     () => new (ByName, [ Here, Later ], [ Later ]));

            // Guards: the message is one entry of the queue, before and after.
            yield return Interrupted("all recipients refused for now (a guard)", "O-41", false,
                                     () => new (_ => "450 4.2.1 Mailbox busy", [ Here, Later ], [ Here, Later ]));

            yield return Interrupted("the mail store failed (a guard)", "O-41", false,
                                     () => new (ByName, [ $"user@{LocalDomain}" ], [ $"user@{LocalDomain}" ], StoreFails: true));

        }

        [TestCaseSource(nameof(InterruptedRetries))]
        [Description("RFC 5321 §6.1: a server that accepts a message \"MUST NOT lose the message for frivolous reasons, such as because the host later crashes\" - a recipient the next hop refused for now still has the message coming, whenever the relay ends")]
        public async Task A_recipient_refused_for_now_survives_the_end_of_the_relay(Func<Object> Attempt, Boolean Stop)
            => await AssertNobodyIsForgotten((InterruptedAttempt) Attempt(), Stop);

        #endregion

        #region D-26: a report that is owed is not lost

        public static IEnumerable<TestCaseData> InterruptedReports()
        {

            var success = new DsnParameters(DsnNotify.Success);

            TestCaseData Case(String Name, Boolean Stop, Func<InterruptedAttempt> Attempt)
                => Interrupted(Name, "D-26", Stop, Attempt);

            yield return Case("the recipient refused",                               false, () => new (ByName, [ Gone ],                [ Gone ]));
            yield return Case("one recipient accepted, one refused",                 false, () => new (ByName, [ Here, Gone ],          [ Gone ]));
            yield return Case("one recipient accepted, two refused",                 false, () => new (ByName, [ Here, Gone, GoneToo ], [ Gone, GoneToo ]));
            yield return Case("refused for now for the last time",                   false, () => new (ByName, [ Later ],               [ Later ], NoRateLimit() with { MaxRetries = 1 }));
            yield return Case("the mail store failed for the last time",             false, () => new (ByName, [ $"user@{LocalDomain}" ], [ $"user@{LocalDomain}" ], NoRateLimit() with { MaxRetries = 1 }, StoreFails: true));
            yield return Case("held back until its time was up",                     false, () => new (ByName, [ Here ],                [ Here ], NoRateLimit() with { GiveUpAfter = TimeSpan.FromSeconds(3) }, HeldBack: true));
            yield return Case("relayed, NOTIFY=SUCCESS, a next hop without DSN",     false, () => new (ByName, [ Here ],                [ Here ], Dsn: success, Extensions: WithoutDsn));
            yield return Case("stored here, NOTIFY=SUCCESS",                         false, () => new (ByName, [ $"user@{LocalDomain}" ], [ $"user@{LocalDomain}" ], Dsn: success));

            yield return Case("the recipient refused",                               true,  () => new (ByName, [ Gone ],                [ Gone ]));
            yield return Case("one recipient accepted, one refused",                 true,  () => new (ByName, [ Here, Gone ],          [ Gone ]));
            yield return Case("relayed, NOTIFY=SUCCESS, a next hop without DSN",     true,  () => new (ByName, [ Here ],                [ Here ], Dsn: success, Extensions: WithoutDsn));

        }

        [TestCaseSource(nameof(InterruptedReports))]
        [Description("RFC 5321 §6.1: \"If there is a delivery failure after acceptance of a message, the receiver-SMTP MUST formulate and mail a notification message\"; RFC 3461 §5.2.2 (b), (c), (f): \"the client MUST issue a \"relayed\" DSN\", \"MUST issue a \"failed\" DSN\" - or, until it has, try the message again")]
        public async Task A_report_owed_to_the_sender_survives_the_end_of_the_relay(Func<Object> Attempt, Boolean Stop)
            => await AssertNobodyIsForgotten((InterruptedAttempt) Attempt(), Stop);

        #endregion

    }

}
