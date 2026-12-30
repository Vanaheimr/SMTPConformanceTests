using System.Collections.Concurrent;
using System.Diagnostics;
using System.Threading.Channels;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// The relay cannot write to its queue for a while - the disk is full, somebody has the file open:
    /// RFC 5321 §6.1, a server that has said 250 "MUST NOT lose the message for frivolous reasons, such
    /// as because the host later crashes or because of a predictable resource shortage". When the disk
    /// has room again, the relay goes on by itself; nobody has to start it anew.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// A file queue whose writes fail when the test says so, as those to a full disk do: nothing of
        /// the change is on the disk then. The retry check comes when the test asks for it, not every
        /// minute.
        /// </summary>
        private sealed class UnreliableQueue(String Path, ILogger Logger) : IMailQueue, IDisposable
        {

            private readonly FileMailQueue     inner        = new (Path, Logger);
            private readonly Channel<Boolean>  retries      = Channel.CreateUnbounded<Boolean>();
            private          Int64             lastFailure  = Stopwatch.GetTimestamp();

            /// <summary>
            /// Whether this write fails: the message, and whether it is put into the queue, not changed.
            /// </summary>
            public volatile Func<QueuedMail, Boolean, Boolean>?  FailWhen;

            /// <summary>
            /// Whether the next look for messages that are due fails.
            /// </summary>
            public volatile Boolean  FailNextLook;

            public ConcurrentQueue<String>  Failures  { get; } = new();

            /// <summary>
            /// The status each message was last written with. The files are left alone while the relay
            /// is at work: on Windows, reading one keeps it from being written (S-97).
            /// </summary>
            public ConcurrentDictionary<String, QueueItemStatus>  Written  { get; } = new();

            /// <summary>
            /// How long ago the last failure was.
            /// </summary>
            public TimeSpan Quiet
                => Stopwatch.GetElapsedTime(Interlocked.Read(ref lastFailure));

            private void Fail(String What)
            {
                Interlocked.Exchange(ref lastFailure, Stopwatch.GetTimestamp());
                Failures.Enqueue(What);
                throw new IOException($"The test's disk is full: {What}");
            }

            public Task EnqueueAsync(QueuedMail mail, CancellationToken ct = default)
            {

                if (FailWhen?.Invoke(mail, true) == true)
                    Fail($"{mail.Id} was to be queued for {String.Join(", ", mail.EnvelopeTo)}");

                return inner.EnqueueAsync(mail, ct);

            }

            public async Task UpdateAsync(QueuedMail mail, CancellationToken ct = default)
            {

                if (FailWhen?.Invoke(mail, false) == true)
                    Fail($"{mail.Id} was to be noted as {mail.Status}");

                var status = mail.Status;
                await inner.UpdateAsync(mail, ct);
                Written[mail.Id] = status;

            }

            public Task RemoveAsync(String id, CancellationToken ct = default)
                => inner.RemoveAsync(id, ct);

            public Task<IReadOnlyList<QueuedMail>> GetPendingAsync(Int32 maxItems = 50, CancellationToken ct = default)
            {

                if (FailNextLook)
                {
                    FailNextLook = false;
                    Fail("the queue was to be looked through");
                }

                return inner.GetPendingAsync(maxItems, ct);

            }

            public Task<QueuedMail?> GetByIdAsync(String id, CancellationToken ct = default)
                => inner.GetByIdAsync(id, ct);

            public Task<Int32> GetQueueLengthAsync(CancellationToken ct = default)
                => inner.GetQueueLengthAsync(ct);

            public Task<IReadOnlyList<QueuedMail>> GetFailedAsync(Int32 maxItems = 100, CancellationToken ct = default)
                => inner.GetFailedAsync(maxItems, ct);

            public ChannelReader<QueuedMail> NewMailReader
                => inner.NewMailReader;

            public void SignalRetryCheck()
                => retries.Writer.TryWrite(true);

            public ChannelReader<Boolean> RetryCheckReader
                => retries.Reader;

            public void Dispose()
                => inner.Dispose();

        }

        /// <summary>
        /// A QueueProcessor on such a queue, which stores what is for <see cref="LocalDomain"/> and
        /// relays the rest through a scripted next hop - one that closes every connection unasked while
        /// <see cref="NextHopIsDown"/>.
        /// </summary>
        private sealed class UnreliableRelay : IAsyncDisposable
        {

            private readonly String              directory  = Directory.CreateTempSubdirectory("smtp-conformance-unreliable-").FullName;
            private readonly CapturingLogger     logger     = new();
            private readonly SmtpServerScript    script;
            private readonly ScriptedSmtpServer  nextHop;
            private readonly QueueProcessor      processor;

            public readonly UnreliableQueue       Queue;
            public readonly CapturingMailStorage  Storage   = new();
            public volatile Boolean               NextHopIsDown;

            public UnreliableRelay(Func<String, String>? RcptReply = null, QueueProcessorConfig? Config = null)
            {

                script     = new SmtpServerScript { RcptReply = RcptReply ?? (_ => "250 2.1.5 Ok") };
                nextHop    = ScriptedSmtpServer.Start(async session => {
                                 if (NextHopIsDown)
                                     session.Abort();
                                 else
                                     await script.RunAsync(session);
                             });
                Queue      = new UnreliableQueue(directory, logger);
                processor  = new QueueProcessor(Queue, ClientFor(nextHop), new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, Queue, logger),
                                                Config ?? NoRateLimit() with { RetryIntervals = [ TimeSpan.FromSeconds(1) ] }, logger) {
                                 LocalDelivery = new LocalDelivery(domain => domain.Equals(LocalDomain, StringComparison.OrdinalIgnoreCase), Storage)
                             };

            }

            public Task StartAsync()
                => processor.StartAsync();

            /// <summary>
            /// Queue a message as an application does, and return its id.
            /// </summary>
            public async Task<String> SendAsync(String Marker, String To)
                => (await new MailSender(Queue, logger).SendAsync("app@client.example", [ To ], LocalMessage(Marker))).Single();

            /// <summary>
            /// How often the next hop took, or the mail store has, a message with this text for this recipient.
            /// </summary>
            public Int32 Arrived(String Text, String To)
            {
                lock (script.Transactions)
                    return script.Transactions.Count(transaction => transaction.RcptToLines.Any(line => line.Contains($"<{To}>", StringComparison.Ordinal)) &&
                                                                    String.Join("\n", transaction.DataLines.Select(line => line.Latin1)).Contains(Text, StringComparison.Ordinal)) +
                           Storage.Messages.Count(message => message.EnvelopeTo.Contains(To) &&
                                                             message.Message.RawMessage.Contains(Text, StringComparison.Ordinal));
            }

            /// <summary>
            /// The writes failed, and nothing more was tried for a while.
            /// </summary>
            public async Task WhenFailedAsync(Int32 AtLeast = 1)
            {

                var deadline = Stopwatch.StartNew();

                while (deadline.Elapsed < TimeSpan.FromSeconds(15) &&
                       (Queue.Failures.Count < AtLeast || Queue.Quiet < TimeSpan.FromMilliseconds(500)))
                    await Task.Delay(50);

                Assume.That(Queue.Failures, Has.Count.GreaterThanOrEqualTo(AtLeast), "the writes the test is about failed" + Explanation);

            }

            /// <summary>
            /// Look for messages that are due, as the relay does every minute, until the condition holds
            /// or the time is over.
            /// </summary>
            public async Task<Boolean> RetryUntilAsync(Func<Boolean> Condition, TimeSpan Within)
            {

                var deadline = Stopwatch.StartNew();

                while (deadline.Elapsed < Within)
                {

                    if (Condition())
                        return true;

                    Queue.SignalRetryCheck();
                    await Task.Delay(200);

                }

                return Condition();

            }

            public String Explanation
                => $"\n--- failed writes ---\n{String.Join("\n", Queue.Failures)}\n--- log ---\n{logger}{Explain(nextHop)}";

            public async ValueTask DisposeAsync()
            {

                // A relay one of whose tasks has ended with an error says so when it is stopped.
                try { await processor.StopAsync(); } catch (IOException) { }

                await nextHop.DisposeAsync();
                Queue.Dispose();

                try { Directory.Delete(directory, recursive: true); } catch { }

            }

        }

        /// <summary>
        /// How long the relay has to try again once the disk has room: the retry interval is a second.
        /// </summary>
        private static readonly TimeSpan TimeToRecover = TimeSpan.FromSeconds(15);

        #endregion


        #region O-48: what became of an attempt could not be written

        /// <summary>
        /// A disk that is full from the moment an attempt has begun: its end cannot be noted, and no
        /// report can be queued.
        /// </summary>
        private static Boolean FullDuringTheAttempt(QueuedMail Mail, Boolean New)
            => New ? Mail.EnvelopeFrom.Length == 0
                   : Mail.Status != QueueItemStatus.Processing;

        [TestCase("later@outbound.test",  "450 4.2.1 Mailbox busy",      TestName = "A_message_is_tried_again_when_the_disk_has_room_again(refused for now)",         Category = TestCategories.KnownIssue,
                  Description = "RFC 5321 §6.1: \"It MUST NOT lose the message for frivolous reasons, such as because the host later crashes or because of a predictable resource shortage\"; §4.5.4.1: \"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender\"")]
        [TestCase("user@" + LocalDomain,  null,                          TestName = "A_message_is_tried_again_when_the_disk_has_room_again(the mail store is full, too)",  Category = TestCategories.KnownIssue,
                  Description = "RFC 5321 §6.1: \"It MUST NOT lose the message for frivolous reasons, such as because the host later crashes or because of a predictable resource shortage\"; §4.2.5: \"if attempts to deliver the message fail due to transient conditions, retrying delivery some reasonable number of times\"")]
        [Property("Finding", "O-48")]
        public async Task A_message_is_tried_again_when_the_disk_has_room_again(String To, String? Refusal)
        {

            var refuse  = true;
            var marker  = $"marker-{Guid.NewGuid():N}";

            await using var relay = new UnreliableRelay(_ => Volatile.Read(ref refuse) ? Refusal! : "250 2.1.5 Ok");

            relay.Storage.FailFor  = Refusal is null ? "Subject:" : null;
            relay.Queue.FailWhen   = FullDuringTheAttempt;

            await relay.SendAsync(marker, To);
            await relay.StartAsync();
            await relay.WhenFailedAsync();

            relay.Storage.FailFor  = null;
            relay.Queue.FailWhen   = null;
            Volatile.Write(ref refuse, false);

            Assert.That(await relay.RetryUntilAsync(() => relay.Arrived(marker, To) > 0, TimeToRecover), Is.True,
                        "the message arrives once the disk has room and nothing refuses it" + relay.Explanation);

        }


        [Test(Description = "RFC 5321 §6.1: \"If there is a delivery failure after acceptance of a message, the receiver-SMTP MUST formulate and mail a notification message\" - also when there was no room for it on the disk at first")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "O-48")]
        public async Task A_bounce_goes_out_when_the_disk_has_room_again()
        {

            const String gone    = "gone@outbound.test";
            var          marker  = $"marker-{Guid.NewGuid():N}";

            await using var relay = new UnreliableRelay(rcpt => rcpt.Contains("gone@") ? "550 5.1.1 No such user" : "250 2.1.5 Ok");

            relay.Queue.FailWhen = FullDuringTheAttempt;

            await relay.SendAsync(marker, gone);
            await relay.StartAsync();
            await relay.WhenFailedAsync();

            relay.Queue.FailWhen = null;

            Assert.That(await relay.RetryUntilAsync(() => relay.Arrived($"Final-Recipient: rfc822; {gone}", "app@client.example") > 0, TimeToRecover), Is.True,
                        "the sender gets a report once the disk has room" + relay.Explanation);

        }


        [TestCase(true,   TestName = "A_message_is_tried_again_after_a_write_that_failed(one write after the attempt)",
                  Description = "RFC 5321 §4.5.4.1 (a guard): a single write that fails after the attempt does not keep the message from its retry")]
        [TestCase(false,  TestName = "A_message_is_tried_again_after_a_write_that_failed(every write from before the attempt)",
                  Description = "RFC 5321 §4.5.4.1 (a guard): a message whose attempt could not even be noted as begun is still in the queue as it was, and tried when the disk has room")]
        [Property("Finding", "O-48")]
        public async Task A_message_is_tried_again_after_a_write_that_failed(Boolean Once)
        {

            const String later   = "later@outbound.test";
            var          refuse  = Once;
            var          left    = Once ? 1 : Int32.MaxValue;
            var          marker  = $"marker-{Guid.NewGuid():N}";

            await using var relay = new UnreliableRelay(_ => Volatile.Read(ref refuse) ? "450 4.2.1 Mailbox busy" : "250 2.1.5 Ok");

            relay.Queue.FailWhen = (mail, isNew) => (Once ? FullDuringTheAttempt(mail, isNew) : !isNew) && Interlocked.Decrement(ref left) >= 0;

            await relay.SendAsync(marker, later);
            await relay.StartAsync();
            await relay.WhenFailedAsync();

            relay.Queue.FailWhen = null;
            Volatile.Write(ref refuse, false);

            Assert.That(await relay.RetryUntilAsync(() => relay.Arrived(marker, later) > 0, TimeToRecover), Is.True, relay.Explanation);

        }

        #endregion


        #region O-49: a write that failed ends the retries of every message

        [TestCase(true,   TestName = "The_relay_goes_on_trying_after_a_failure_of_its_queue(a message held back could not be noted)",  Category = TestCategories.KnownIssue)]
        [TestCase(false,  TestName = "The_relay_goes_on_trying_after_a_failure_of_its_queue(the queue could not be looked through)",    Category = TestCategories.KnownIssue)]
        [Description("RFC 5321 §4.5.4.1: \"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender\"; \"Retries continue until the message is transmitted or the sender gives up\" - a failure of the queue at one retry check does not end them for every message")]
        [Property("Finding", "O-49")]
        public async Task The_relay_goes_on_trying_after_a_failure_of_its_queue(Boolean HeldBack)
        {

            const String first   = "first@outbound.test";
            const String second  = "second@outbound.test";
            var          marker  = $"marker-{Guid.NewGuid():N}";

            await using var relay = new UnreliableRelay { NextHopIsDown = true };
            await relay.StartAsync();

            // The next hop is down: the first message waits for its retry, the second for the first.
            var firstId   = await relay.SendAsync(marker, first);
            await WhenDeferred(relay, firstId);
            var secondId  = await relay.SendAsync(marker, second);
            await WhenDeferred(relay, secondId);

            // Both are due: one tries the next hop, the other is held back meanwhile - or the look
            // for what is due fails.
            await Task.Delay(1_500);

            var failed = 0;
            if (HeldBack)
                relay.Queue.FailWhen = (mail, isNew) => !isNew && mail.Status == QueueItemStatus.Deferred && Interlocked.Exchange(ref failed, 1) == 0;
            else
                relay.Queue.FailNextLook = true;

            relay.NextHopIsDown = false;
            relay.Queue.SignalRetryCheck();
            await relay.WhenFailedAsync();

            relay.Queue.FailWhen = null;

            Assert.That(await relay.RetryUntilAsync(() => relay.Arrived(marker, first) > 0 && relay.Arrived(marker, second) > 0, TimeToRecover), Is.True,
                        $"both messages arrive - first: {relay.Arrived(marker, first)}, second: {relay.Arrived(marker, second)}" + relay.Explanation);

        }


        [Test(Description = "RFC 5321 §4.5.4.1 (a guard): messages that waited for a next hop that was down go when it is back")]
        [Property("Finding", "O-49")]
        public async Task Messages_that_waited_for_the_next_hop_go_when_it_is_back()
        {

            const String first   = "first@outbound.test";
            var          marker  = $"marker-{Guid.NewGuid():N}";

            await using var relay = new UnreliableRelay { NextHopIsDown = true };
            await relay.StartAsync();

            await WhenDeferred(relay, await relay.SendAsync(marker, first));

            relay.NextHopIsDown = false;

            Assert.That(await relay.RetryUntilAsync(() => relay.Arrived(marker, first) > 0, TimeToRecover), Is.True, relay.Explanation);

        }


        [Test(Description = "RFC 5321 §4.5.4.1: a system \"has some method for requesting immediate attention for a new piece of outgoing mail\" (no requirement) - a message that could not be noted as waiting does not take it from every later one")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "O-49")]
        public async Task A_new_message_goes_at_once_after_a_failure_of_the_queue()
        {

            var marker = $"marker-{Guid.NewGuid():N}";
            var failed = 0;

            await using var relay = new UnreliableRelay(Config: NoRateLimit() with { DomainCooldownSeconds = 60 });
            await relay.StartAsync();

            relay.Queue.FailWhen = (mail, isNew) => !isNew && mail.Status == QueueItemStatus.Deferred && Interlocked.Exchange(ref failed, 1) == 0;

            // The second message for a domain within the cooldown waits; that cannot be written.
            await relay.SendAsync(marker, "one@outbound.test");
            await relay.SendAsync(marker, "two@outbound.test");
            await relay.WhenFailedAsync();

            // One for another domain, which nothing holds back.
            await relay.SendAsync(marker, "three@other.test");

            var deadline = Stopwatch.StartNew();
            while (deadline.Elapsed < TimeSpan.FromSeconds(10) && relay.Arrived(marker, "three@other.test") == 0)
                await Task.Delay(50);

            Assert.That(relay.Arrived(marker, "three@other.test"), Is.EqualTo(1), relay.Explanation);

        }

        private static async Task WhenDeferred(UnreliableRelay Relay, String Id)
        {

            Boolean Waits()
                => Relay.Queue.Written.TryGetValue(Id, out var status) && status == QueueItemStatus.Deferred;

            var deadline = Stopwatch.StartNew();
            while (deadline.Elapsed < TimeSpan.FromSeconds(15) && !Waits())
                await Task.Delay(50);

            Assume.That(Waits(), Is.True, "the message waits" + Relay.Explanation);

        }

        #endregion


        #region O-50: a message that arrived is sent again when that could not be written

        [TestCase("here@outbound.test",   TestName = "A_message_that_arrived_is_not_sent_again(relayed)",      Category = TestCategories.KnownIssue)]
        [TestCase("user@" + LocalDomain,  TestName = "A_message_that_arrived_is_not_sent_again(stored here)",  Category = TestCategories.KnownIssue)]
        [Description("RFC 5321 §4.5.4.1: \"Retries continue until the message is transmitted or the sender gives up\" - a message the next hop has taken is transmitted, also when the relay could not write that down at its first try")]
        [Property("Finding", "O-50")]
        public async Task A_message_that_arrived_is_not_sent_again(String To)
        {

            var marker = $"marker-{Guid.NewGuid():N}";
            var failed = 0;

            await using var relay = new UnreliableRelay();

            relay.Queue.FailWhen = (mail, isNew) => !isNew && mail.Status == QueueItemStatus.Delivered && Interlocked.Exchange(ref failed, 1) == 0;

            await relay.SendAsync(marker, To);
            await relay.StartAsync();
            await relay.WhenFailedAsync();

            Assume.That(relay.Arrived(marker, To), Is.EqualTo(1), "the message arrived" + relay.Explanation);

            await relay.RetryUntilAsync(() => relay.Arrived(marker, To) > 1, TimeSpan.FromSeconds(5));

            Assert.That(relay.Arrived(marker, To), Is.EqualTo(1), "the message is sent once" + relay.Explanation);

        }


        [Test(Description = "RFC 5321 §4.5.4.1 (a guard): a message that arrived, and was noted as delivered, is not sent again at the next retry check")]
        [Property("Finding", "O-50")]
        public async Task A_message_noted_as_delivered_is_sent_once()
        {

            const String here    = "here@outbound.test";
            var          marker  = $"marker-{Guid.NewGuid():N}";

            await using var relay = new UnreliableRelay();

            await relay.SendAsync(marker, here);
            await relay.StartAsync();
            await relay.RetryUntilAsync(() => relay.Arrived(marker, here) > 1, TimeSpan.FromSeconds(3));

            Assert.That(relay.Arrived(marker, here), Is.EqualTo(1), relay.Explanation);

        }

        #endregion

    }

}
