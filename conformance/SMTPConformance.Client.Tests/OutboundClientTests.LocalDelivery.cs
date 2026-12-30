using System.Diagnostics;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// A queued message for one of the server's own domains: the QueueProcessor, given a
    /// LocalDelivery, stores it in the mail store instead of sending it out (RFC 5321 §4.4, final
    /// delivery). The message is queued as an application queues one (MailSender); a message for
    /// another domain goes to the scripted next hop, as do the reports for the sender.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        private const String LocalDomain = "local.hermod.test";

        /// <summary>
        /// A QueueProcessor that stores what is queued for <see cref="LocalDomain"/> and relays the rest
        /// through the scripted next hop; the queue it reads, which the reports go into as well; and the
        /// mail store.
        /// </summary>
        private sealed class LocalRelay(ScriptedSmtpServer NextHop, QueueProcessorConfig Config) : IAsyncDisposable
        {

            public  readonly CapturingMailQueue    Queue    = new();
            public  readonly CapturingMailStorage  Storage  = new();
            private readonly CapturingLogger       logger   = new();
            private          QueueProcessor?       processor;

            public async Task<LocalRelay> StartAsync()
            {

                processor = new QueueProcessor(Queue, ClientFor(NextHop), new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, Queue, logger),
                                               Config, logger) {
                                LocalDelivery = new LocalDelivery(domain => domain.Equals(LocalDomain, StringComparison.OrdinalIgnoreCase), Storage)
                            };

                await processor.StartAsync();

                return this;

            }

            /// <summary>
            /// Queue the message as an application does, and wait until the queue has done with it:
            /// delivered, deferred or failed - and the reports it made are queued.
            /// </summary>
            public async Task<QueuedMail> SendAsync(String Sender, String Recipient, String Message, DsnParameters? Dsn = null)
            {

                var id       = (await new MailSender(Queue, logger).SendAsync(Sender, [ Recipient ], Message, Dsn)).Single();

                var deadline = Stopwatch.StartNew();
                while (deadline.Elapsed < TimeSpan.FromSeconds(10) &&
                       Queue.Queued.FirstOrDefault(mail => mail.Id == id)?.Status is null or QueueItemStatus.Pending or QueueItemStatus.Processing)
                    await Task.Delay(50);

                await Task.Delay(300);      // the reports
                await NextHop.WhenIdleAsync();

                return Queue.Queued.First(mail => mail.Id == id);

            }

            /// <summary>
            /// The reports queued for the given sender.
            /// </summary>
            public IReadOnlyList<QueuedMail> ReportsTo(String Sender)
                => [ .. Queue.Queued.Where(mail => mail.EnvelopeFrom.Length == 0 && mail.EnvelopeTo.Contains(Sender, StringComparer.OrdinalIgnoreCase)) ];

            public String Explain(QueuedMail Mail)
                => $"\n--- queued: {Mail.Status}, {Mail.LastError}, via {Mail.RemoteMx}: {Mail.RemoteResponse} ---" +
                   String.Concat(Storage.Messages.Select((stored, i) => $"\n--- stored {i + 1} ---\n{stored.Raw}")) +
                   String.Concat(Queue.Queued.Where(mail => mail.Id != Mail.Id).Select((report, i) => $"\n--- queued {i + 1} (to {String.Join(", ", report.EnvelopeTo)}) ---\n{report.MessageContent}")) +
                   $"\n--- log ---\n{logger}";

            public async ValueTask DisposeAsync()
            {
                if (processor is not null)
                {
                    await processor.StopAsync();
                    await processor.DisposeAsync();
                }
            }

        }

        private static String LocalMessage(String Marker, params String[] HeaderFields)
            => String.Concat(HeaderFields.Select(field => field + "\r\n")) +
               $"From: app@client.example\r\nTo: user@{LocalDomain}\r\nSubject: {Marker}\r\nMessage-ID: <{Marker}@client.example>\r\n" +
               "Date: Sun, 06 Dec 2026 10:00:00 +0000\r\n\r\nhello\r\n";

        private static String[] FieldsOf(String Text, String Name)
            => [ .. Regex.Matches(Text, $@"(?im)^{Regex.Escape(Name)}:[ \t]*(.*?)\r?$").Select(match => match.Groups[1].Value.Trim()) ];

        #endregion


        #region D-18: the DSN of a message the queue delivered here says "delivered"

        // RFC 3461 §5.2.2: "If the SMTP server [...] successfully delivers the message to the
        // recipient's mailbox [...] and the NOTIFY parameter included the value SUCCESS, a "delivered"
        // DSN MUST be issued"; RFC 3464 §2.3.3: "relayed" - "the message has been relayed or gatewayed
        // into an environment that does not accept responsibility for generating DSNs upon successful
        // delivery". §2.3.5: Remote-MTA is "the MTA that reported the delivery status" - a host, as
        // mta-name-type "dns" says; §2.3.6: Diagnostic-Code is "the actual diagnostic code issued by
        // the mail transport". A message stored here spoke to no MTA, and no SMTP reply was issued.

        [Test(Description = "RFC 3461 §5.2.2: a message delivered to the recipient's mailbox, NOTIFY=SUCCESS - \"a \\\"delivered\\\" DSN MUST be issued\": the queue stored it here, its DSN says Action: delivered, not relayed")]
        [Property("Finding", "D-18")]
        public async Task The_DSN_of_a_message_the_queue_stored_here_says_delivered()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());
            await using var relay   = await new LocalRelay(nextHop, NoRateLimit()).StartAsync();

            var marker  = $"marker-{Guid.NewGuid():N}";
            var mail    = await relay.SendAsync("app@client.example", $"user@{LocalDomain}", LocalMessage(marker), new DsnParameters(DsnNotify.Success));
            var report  = relay.ReportsTo("app@client.example").FirstOrDefault()?.MessageContent;

            Assume.That(relay.Storage.CountWithMarker(marker), Is.EqualTo(1), "the queue stored the message here" + relay.Explain(mail));
            Assert.That(report, Is.Not.Null, "a DSN for NOTIFY=SUCCESS" + relay.Explain(mail));
            Assert.That(FieldsOf(report!, "Action"), Is.EqualTo(new[] { "delivered" }), relay.Explain(mail));

        }


        [Test(Description = "RFC 3464 §2.3.5, §2.3.6: Remote-MTA names the MTA the message went to, Diagnostic-Code is the code a mail transport issued - a message the queue stored here went to none, and its DSN has neither")]
        [Property("Finding", "D-18")]
        public async Task The_DSN_of_a_message_the_queue_stored_here_names_no_remote_MTA()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());
            await using var relay   = await new LocalRelay(nextHop, NoRateLimit()).StartAsync();

            var marker  = $"marker-{Guid.NewGuid():N}";
            var mail    = await relay.SendAsync("app@client.example", $"user@{LocalDomain}", LocalMessage(marker), new DsnParameters(DsnNotify.Success));
            var report  = relay.ReportsTo("app@client.example").FirstOrDefault()?.MessageContent;

            Assume.That(relay.Storage.CountWithMarker(marker), Is.EqualTo(1), "the queue stored the message here" + relay.Explain(mail));
            Assume.That(report, Is.Not.Null, "a DSN for NOTIFY=SUCCESS" + relay.Explain(mail));

            Assert.Multiple(() => {
                Assert.That(FieldsOf(report!, "Remote-MTA"),      Is.Empty, relay.Explain(mail));
                Assert.That(FieldsOf(report!, "Diagnostic-Code"), Is.Empty, relay.Explain(mail));
            });

        }


        [Test(Description = "RFC 3464 §2.3.3 (a guard): a message relayed to a next hop without DSN, NOTIFY=SUCCESS - Action: relayed, Remote-MTA the next hop")]
        [Property("Finding", "D-18")]
        public async Task The_DSN_of_a_message_relayed_to_a_next_hop_without_DSN_says_relayed()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript { Extensions = [ "PIPELINING", "8BITMIME", "ENHANCEDSTATUSCODES" ] });
            await using var relay   = await new LocalRelay(nextHop, NoRateLimit()).StartAsync();

            var marker  = $"marker-{Guid.NewGuid():N}";
            var mail    = await relay.SendAsync("app@client.example", "user@outbound.test", LocalMessage(marker), new DsnParameters(DsnNotify.Success));
            var report  = relay.ReportsTo("app@client.example").FirstOrDefault()?.MessageContent;

            Assume.That(mail.Status, Is.EqualTo(QueueItemStatus.Delivered), relay.Explain(mail) + Explain(nextHop));
            Assert.That(report, Is.Not.Null, "a DSN for NOTIFY=SUCCESS" + relay.Explain(mail));
            Assert.Multiple(() => {
                Assert.That(FieldsOf(report!, "Action"),     Is.EqualTo(new[] { "relayed" }), relay.Explain(mail));
                Assert.That(FieldsOf(report!, "Remote-MTA"), Is.Not.Empty,                   relay.Explain(mail));
            });

        }

        #endregion

        #region O-37: the message the queue stores here has one Return-Path

        // RFC 5321 §4.4: "When the delivery SMTP server makes the "final delivery" of a message, it
        // inserts a return-path line at the beginning of the mail data"; "exactly one return path
        // SHOULD be present when the message is delivered"; "SMTP servers making final delivery MAY
        // remove Return-path header fields before adding their own". The server does so with what
        // arrives over SMTP; a message an application queues may carry one too - one it stored, and
        // now passes on.

        [Test(Description = "RFC 5321 §4.4: \"exactly one return path SHOULD be present when the message is delivered\" - a queued message that carries a Return-Path of its own, stored here: one Return-Path, the reverse-path of its envelope")]
        [Property("Finding", "O-37")]
        public async Task A_message_the_queue_stores_here_has_one_Return_Path()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());
            await using var relay   = await new LocalRelay(nextHop, NoRateLimit()).StartAsync();

            var marker  = $"marker-{Guid.NewGuid():N}";
            var mail    = await relay.SendAsync("app@client.example", $"user@{LocalDomain}", LocalMessage(marker, "Return-Path: <someone@elsewhere.example>"));
            var stored  = await relay.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, "the queue stored the message here" + relay.Explain(mail));
            Assert.That(FieldsOf(stored!.Raw.Split("\r\n\r\n")[0], "Return-Path"), Is.EqualTo(new[] { "<app@client.example>" }), relay.Explain(mail));

        }


        [Test(Description = "RFC 5321 §4.4 (a guard): \"it inserts a return-path line at the beginning of the mail data\" - a queued message stored here begins with the Return-Path of its envelope")]
        [Property("Finding", "O-37")]
        public async Task A_message_the_queue_stores_here_begins_with_its_Return_Path()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());
            await using var relay   = await new LocalRelay(nextHop, NoRateLimit()).StartAsync();

            var marker  = $"marker-{Guid.NewGuid():N}";
            var mail    = await relay.SendAsync("app@client.example", $"user@{LocalDomain}", LocalMessage(marker));
            var stored  = await relay.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, "the queue stored the message here" + relay.Explain(mail));
            Assert.That(stored!.Raw, Does.StartWith("Return-Path: <app@client.example>\r\n"), relay.Explain(mail));

        }

        #endregion

        #region O-38: a delivery that fails with an error is given up on, too

        // RFC 5321 §4.5.4.1: "Retries continue until the message is transmitted or the sender gives
        // up"; "The parameters to the retry algorithm MUST be configurable"; §6.1: "If there is a
        // delivery failure after acceptance of a message, the receiver-SMTP MUST formulate and mail a
        // notification message". A mail store that cannot take the message - a disk that is full - is
        // a failure for now, as a 451 of a next hop is; past the give-up time, either is given up on.

        [Test(Description = "RFC 5321 §4.5.4.1, §6.1: past the give-up time a message is given up on and its sender told - a message the mail store keeps failing to take, with no give-up time left (GiveUpAfter zero): failed, and bounced")]
        [Property("Finding", "O-38")]
        public async Task A_message_the_mail_store_cannot_take_is_given_up_on_at_the_give_up_time()
        {

            var config = new QueueProcessorConfig { DomainCooldownSeconds = 0, MaxDeliveriesPerDomain = 1000, SendDelayNotifications = false, GiveUpAfter = TimeSpan.Zero };

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());
            await using var relay   = await new LocalRelay(nextHop, config).StartAsync();

            var marker  = $"marker-{Guid.NewGuid():N}";
            relay.Storage.FailFor = marker;

            var mail    = await relay.SendAsync("app@client.example", $"user@{LocalDomain}", LocalMessage(marker));

            Assert.Multiple(() => {
                Assert.That(mail.Status,                             Is.EqualTo(QueueItemStatus.Failed), "given up on" + relay.Explain(mail));
                Assert.That(relay.ReportsTo("app@client.example"),   Is.Not.Empty,                       "the sender learns of it" + relay.Explain(mail));
            });

        }


        [Test(Description = "RFC 5321 §4.5.4.1 (a guard): \"Retries continue until the message is transmitted or the sender gives up\" - by default a message the mail store could not take is kept for its retry")]
        [Property("Finding", "O-38")]
        public async Task By_default_a_message_the_mail_store_cannot_take_is_kept()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());
            await using var relay   = await new LocalRelay(nextHop, NoRateLimit()).StartAsync();

            var marker  = $"marker-{Guid.NewGuid():N}";
            relay.Storage.FailFor = marker;

            var mail    = await relay.SendAsync("app@client.example", $"user@{LocalDomain}", LocalMessage(marker));

            Assert.Multiple(() => {
                Assert.That(mail.Status,                             Is.EqualTo(QueueItemStatus.Deferred), relay.Explain(mail));
                Assert.That(relay.ReportsTo("app@client.example"),   Is.Empty,                             relay.Explain(mail));
            });

        }

        #endregion

    }

}
