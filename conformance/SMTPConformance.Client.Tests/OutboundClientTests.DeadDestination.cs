using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 §4.5.4.1, RFC 3461 §5.2.5: a destination that is away, and the messages that wait for
    /// it - what they cost the mail for everybody else, and what their senders hear of it.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region O-67, D-30: the messages that wait for a destination that failed

        /// <summary>
        /// A relay with a queue on disk and two ways out: mail from "dead.test" goes to a port nobody
        /// listens on, all other mail to the scripted next hop.
        /// </summary>
        private sealed class RelayWithDeadDestination : IAsyncDisposable
        {

            private readonly String           directory  = Directory.CreateTempSubdirectory("smtp-conformance-dead-").FullName;
            private readonly QueueProcessor   processor;

            /// <summary>
            /// A message from before the relay was started, for another destination, deferred for an hour.
            /// </summary>
            public String           Other   { get; }


            public FileMailQueue    Queue   { get; }
            public CapturingLogger  Log     { get; } = new();

            public RelayWithDeadDestination(ScriptedSmtpServer Alive, QueueProcessorConfig Config)
            {

                // Bound and closed again: nobody listens there.
                var closed = new System.Net.Sockets.TcpListener(System.Net.IPAddress.Loopback, 0);
                closed.Start();
                var port   = (UInt16) ((System.Net.IPEndPoint) closed.LocalEndpoint).Port;
                closed.Stop();

                // It is no new one for the processor: another queue has written it.
                using (Queue = new FileMailQueue(directory, Log))
                {
                    Other = Enqueue("app@client.example", "user@other.test").GetAwaiter().GetResult();
                    DueAt(Other, DateTimeOffset.UtcNow.AddHours(1)).GetAwaiter().GetResult();
                }

                Queue      = new FileMailQueue(directory, Log);

                var client = new SMTPOutboundClient(ConfigFor(Alive) with { ConnectTimeoutMs = 1_000 }, null, new StubDnsClient(), Log,
                                                    smartHostFor: from => from.Equals("dead.test", StringComparison.OrdinalIgnoreCase)
                                                                                ? new SmartHostRoute("127.0.0.1", IPPort.Parse(port))
                                                                                : new SmartHostRoute("127.0.0.1", IPPort.Parse(Alive.Port)));

                processor  = new QueueProcessor(Queue, client, new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, Queue, Log), Config, Log);

            }

            public Task StartAsync()
                => processor.StartAsync();

            /// <summary>
            /// Queue a message from an address whose way out is the dead one or the other.
            /// </summary>
            public async Task<String> Enqueue(String From, String To)
                => (await new MailSender(Queue, Log).SendAsync(From, [ To ], $"From: {From}\r\nTo: {To}\r\nSubject: {To}\r\n\r\nhello\r\n")).Single();

            /// <summary>
            /// Say when a deferred message is due.
            /// </summary>
            public async Task DueAt(String Id, DateTimeOffset Time)
            {
                var mail        = await Queue.GetByIdAsync(Id) ?? throw new InvalidOperationException($"{Id} is not in the queue.\n{Log}");
                mail.Status     = QueueItemStatus.Deferred;
                mail.NextRetry  = Time;
                await Queue.UpdateAsync(mail);
            }

            /// <summary>
            /// The message, once it waits for a later attempt.
            /// </summary>
            public async Task<QueuedMail> WhenDeferred(String Id)
            {

                for (var waited = Stopwatch.StartNew(); waited.Elapsed < TimeSpan.FromSeconds(20); await Task.Delay(50))
                    if (await Queue.GetByIdAsync(Id) is { Status: QueueItemStatus.Deferred } mail)
                        return mail;

                throw new InvalidOperationException($"{Id} is not deferred.\n{Log}");

            }

            public async ValueTask DisposeAsync()
            {
                await processor.StopAsync();
                await processor.DisposeAsync();
                Queue.Dispose();
                Directory.Delete(directory, recursive: true);
            }

        }


        [TestCase( 5)]
        [TestCase(60)]
        [Property("Finding", "O-67")]
        [Description("RFC 5321 §4.5.4.1: \"mail that cannot be transmitted immediately MUST be queued and periodically retried by the sender\" - also when more messages wait for a destination that is away than one look at the queue takes")]
        public async Task A_backlog_for_a_dead_destination_does_not_keep_another_from_its_retry(Int32 Backlog)
        {

            var script              = new SmtpServerScript();
            await using var alive   = ScriptedSmtpServer.Start(script);
            await using var relay   = new RelayWithDeadDestination(alive, NoRateLimit() with { RetryIntervals = [ TimeSpan.FromSeconds(20) ] });
            await relay.StartAsync();

            // One finds out that the destination is away; the others wait until it is tried again.
            var until    = (await relay.WhenDeferred(await relay.Enqueue("app@dead.test", "user@away.test"))).NextRetry;
            var waiting  = new List<String>();

            for (var i = 0; i < Backlog; i++)
                waiting.Add(await relay.Enqueue("app@dead.test", $"user{i}@away.test"));

            foreach (var id in waiting)
                await relay.WhenDeferred(id);

            await relay.DueAt(relay.Other, until.AddMilliseconds(1));

            Assert.That(DateTimeOffset.UtcNow, Is.LessThan(until), "all of it is queued before any is due");

            await Task.Delay(until.AddMilliseconds(500) - DateTimeOffset.UtcNow);
            relay.Queue.SignalRetryCheck();

            // Each of those that are put off is written to the disk first, which takes its time. But the
            // relay looks at the queue once a minute: it is this look that takes the message, or none.
            for (var waited = Stopwatch.StartNew(); waited.Elapsed < TimeSpan.FromSeconds(30) && Recipients(script).Length == 0;)
                await Task.Delay(50);

            Assert.That(Recipients(script), Has.Length.EqualTo(1), $"the message for the other destination is retried, {Backlog} wait for the one that is away{Explain(alive)}");

        }


        [TestCase("first@dead.test")]
        [TestCase("waiting@dead.test")]
        [Property("Finding", "D-30")]
        [Description("RFC 3461 §5.2.5: when a message is delayed \"for an extended length of time (to be determined by the MTA)\", the MTA \"MAY issue a \"delayed\" DSN\" - no requirement. But a relay that is set to do so says it to the sender of every message that is late, not only of the one that tries the destination")]
        public async Task The_sender_of_every_message_that_waits_hears_of_the_delay(String Sender)
        {

            var script              = new SmtpServerScript();
            await using var alive   = ScriptedSmtpServer.Start(script);
            await using var relay   = new RelayWithDeadDestination(alive, NoRateLimit() with {
                                                                               RetryIntervals          = [ TimeSpan.FromSeconds(2) ],
                                                                               SendDelayNotifications  = true,
                                                                               DelayNotificationAfter  = TimeSpan.FromMilliseconds(100)
                                                                           });
            await relay.StartAsync();

            // The first one tries the destination whenever that is tried, and the other one waits for it.
            var until    = (await relay.WhenDeferred(await relay.Enqueue("first@dead.test", "user@away.test"))).NextRetry;
            var waiting  = await relay.Enqueue("waiting@dead.test", "user@away.test");

            await relay.WhenDeferred(waiting);
            await relay.DueAt(waiting, until.AddMilliseconds(5));

            String[] Told()
                => [ .. Recipients(script).Where(line => line.Contains(Sender, StringComparison.OrdinalIgnoreCase)) ];

            for (var waited = Stopwatch.StartNew(); waited.Elapsed < TimeSpan.FromSeconds(8) && Told().Length == 0; await Task.Delay(200))
                relay.Queue.SignalRetryCheck();

            Assert.That(Told(), Is.Not.Empty, $"{Sender} is told{Explain(alive)}\n--- relay log ---\n{String.Join('\n', relay.Log.Lines.TakeLast(40))}");

        }

        #endregion

    }

}
