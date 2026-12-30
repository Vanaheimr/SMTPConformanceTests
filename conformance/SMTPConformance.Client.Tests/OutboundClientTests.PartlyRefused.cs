using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// A message for several recipients, one of whom the next hop refuses for now, while it takes the
    /// others or refuses them for good: when that one is tried again, and when it is given up on. RFC
    /// 5321 §4.5.4.1 makes no difference between a message refused for now as a whole and one recipient
    /// of it - and OutboundClientTests.Retries asks the same of the former.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// What became of a message some recipients of which were refused.
        /// </summary>
        /// <param name="Attempts">How often the next hop saw a RCPT for each recipient.</param>
        /// <param name="Waiting">What waits in the queue.</param>
        /// <param name="Reports">What was queued for the sender.</param>
        /// <param name="Start">When the message was queued.</param>
        private sealed record PartlyRefused(IReadOnlyDictionary<String, Int32>  Attempts,
                                            IReadOnlyList<QueuedMail>           Waiting,
                                            IReadOnlyList<QueuedMail>           Reports,
                                            DateTimeOffset                      Start,
                                            String                              Transcript)
        {

            public String Explain()
                => $"\nattempts: {String.Join(", ", Attempts.Select(attempt => $"{attempt.Key} {attempt.Value}x"))}" +
                   String.Concat(Waiting.Select(mail => $"\nwaiting: {mail.Id} for {String.Join(", ", mail.EnvelopeTo)}, {mail.Status}, retry count {mail.RetryCount}, next after {(mail.NextRetry - Start).TotalMinutes:F1} minutes")) +
                   $"\nreports: {Reports.Count}" +
                   "\n--- wire (server side) ---\n" + Transcript;

        }

        /// <summary>
        /// Relay one message for the given recipients, and see for a while what the relay does after
        /// the first attempt.
        /// </summary>
        private static async Task<PartlyRefused> RelayPartly(Func<String, String> Reply, QueueProcessorConfig Config, params String[] To)
        {

            var attempts = new ConcurrentDictionary<String, Int32>();

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript {
                                          RcptReply = recipient => {
                                              attempts.AddOrUpdate(recipient, 1, (_, count) => count + 1);
                                              return Reply(recipient);
                                          }
                                      });
            await using var relay   = await new RetryRelay(nextHop, Config).StartAsync();

            var start = DateTimeOffset.UtcNow;

            await relay.SendAsync(Envelope(To));

            // An attempt that comes at once has come by then.
            var clock = Stopwatch.StartNew();
            while (clock.Elapsed < TimeSpan.FromSeconds(2) && attempts.Values.All(count => count < 2))
                await Task.Delay(50);

            await Task.Delay(300);
            await nextHop.WhenIdleAsync();

            var queued = relay.Queue.Queued;

            return new (new Dictionary<String, Int32>(attempts),
                        [.. queued.Where(mail => mail.EnvelopeFrom.Length > 0 && mail.Status is not (QueueItemStatus.Delivered or QueueItemStatus.Failed))],
                        [.. queued.Where(mail => mail.EnvelopeFrom.Length == 0)],
                        start,
                        nextHop.Transcript.ToString());

        }

        #endregion


        #region O-42: a recipient refused for now is not tried again at once

        public static IEnumerable<TestCaseData> RefusedBesideAnother()
        {

            TestCaseData Case(String Name, Func<String, String> Reply, QueueProcessorConfig Config, TimeSpan Interval, params String[] To)
                => new TestCaseData(Reply, Config, Interval, To).SetName($"Refused for now, tried again in time: {Name}")
                                                                .SetProperty("Finding", "O-42");

            var halfAnHour = TimeSpan.FromMinutes(30);

            yield return Case("the other recipient accepted",                             ByName, NoRateLimit(),              halfAnHour, Here, Later);
            yield return Case("the other recipient refused for good",                     ByName, NoRateLimit(),              halfAnHour, Gone, Later);
            yield return Case("the other recipient accepted, the default configuration",  ByName, new QueueProcessorConfig(), halfAnHour, Here, Later);

            yield return Case("the other recipient accepted, this one greylisted",
                              recipient => recipient == Later ? "451 4.7.1 Greylisted, come back in 15 minutes" : "250 2.1.5 Ok",
                              NoRateLimit(), halfAnHour, Here, Later);

            yield return Case("the other recipient accepted, an interval of three hours",
                              ByName, new QueueProcessorConfig { RetryIntervals = [ TimeSpan.FromHours(3) ] }, TimeSpan.FromHours(3), Here, Later);

            yield return Case("both recipients refused for now (a guard)",                _ => "450 4.2.1 Mailbox busy", NoRateLimit(), halfAnHour, Here, Later);

        }

        [TestCaseSource(nameof(RefusedBesideAnother))]
        [Description("RFC 5321 §4.5.4.1: \"The sender MUST delay retrying a particular destination after one attempt has failed. In general, the retry interval SHOULD be at least 30 minutes\" - for a recipient refused for now as for a message, whatever became of the other recipients")]
        public async Task A_recipient_refused_for_now_beside_another_waits_for_its_retry(Func<String, String> Reply, QueueProcessorConfig Config, TimeSpan Interval, String[] To)
        {

            var run   = await RelayPartly(Reply, Config, To);
            var retry = run.Waiting.SingleOrDefault(mail => mail.EnvelopeTo.Contains(Later));

            Assert.That(retry, Is.Not.Null, "the recipient refused for now has the message coming" + run.Explain());

            Assert.Multiple(() => {
                Assert.That(run.Attempts[Later],         Is.EqualTo(1),                       "not tried again at once"             + run.Explain());
                Assert.That(retry!.NextRetry - run.Start, Is.GreaterThanOrEqualTo(Interval),  "tried again when the interval is up" + run.Explain());
            });

        }


        [Test(Description = "RFC 5321 §4.5.3.1.8, §4.5.3.1.10 (a guard): a client \"SHOULD be prepared to transmit in 100-recipient \\\"chunks\\\" if the server declines to accept more than 100 recipients in a single message\" - 452 4.5.3 says nothing of the recipient, and the next chunk goes in the next transaction")]
        [Property("Finding", "O-42")]
        public async Task Recipients_over_the_limit_of_the_next_hop_go_in_the_next_transactions()
        {

            const Int32 Limit = 100;

            var recipients = Enumerable.Range(1, 250).Select(i => $"r{i}@outbound.test").ToArray();
            var accepted   = new ConcurrentDictionary<String, Boolean>();
            var script     = (SmtpServerScript?) null;
            var last       = 0;
            var room       = 0;

            script = new SmtpServerScript {
                         RcptReply = recipient => {

                             // A new transaction, a new recipients buffer.
                             lock (script!.Transactions)
                             {
                                 if (script.Transactions.Count != last)
                                 {
                                     last = script.Transactions.Count;
                                     room = Limit;
                                 }
                             }

                             if (room == 0)
                                 return "452 4.5.3 Too many recipients";

                             room--;
                             accepted[recipient] = true;
                             return "250 2.1.5 Ok";

                         }
                     };

            await using var nextHop = ScriptedSmtpServer.Start(script);
            await using var relay   = await new RetryRelay(nextHop, NoRateLimit()).StartAsync();

            // The recipients in the envelope alone: a To: field of all of them would be a line too long.
            await new MailSender(relay.Queue, new CapturingLogger()).SendAsync("app@client.example", recipients, LocalMessage($"marker-{Guid.NewGuid():N}"));

            var clock = Stopwatch.StartNew();
            while (clock.Elapsed < TimeSpan.FromSeconds(15) && accepted.Count < recipients.Length)
                await Task.Delay(50);

            await Task.Delay(300);
            await nextHop.WhenIdleAsync();

            Assert.Multiple(() => {
                Assert.That(accepted,                                                            Has.Count.EqualTo(recipients.Length), "every recipient has the message");
                Assert.That(script.Transactions,                                                 Has.Count.EqualTo(3),                 "100, 100 and 50");
                Assert.That(relay.Queue.Queued.Where(report => report.EnvelopeFrom.Length == 0), Is.Empty,                             "no bounce");
            });

        }

        #endregion

        #region O-43: a recipient refused for now is given up on in time

        public static IEnumerable<TestCaseData> LimitsOfTheOperator()
        {

            TestCaseData Case(String Name, Func<QueueProcessorConfig> Config, params String[] To)
                => new TestCaseData(Config, To).SetName($"Refused for now for the last time: {Name}")
                                               .SetProperty("Finding", "O-43");

            yield return Case("one attempt allowed, the other recipient accepted",          () => NoRateLimit() with { MaxRetries  = 1             }, Here, Later);
            yield return Case("one attempt allowed, the other recipient refused for good",  () => NoRateLimit() with { MaxRetries  = 1             }, Gone, Later);
            yield return Case("the give-up time is over, the other recipient accepted",     () => NoRateLimit() with { GiveUpAfter = TimeSpan.Zero }, Here, Later);
            yield return Case("one attempt allowed, no other recipient (a guard)",          () => NoRateLimit() with { MaxRetries  = 1             }, Later);
            yield return Case("the give-up time is over, no other recipient (a guard)",     () => NoRateLimit() with { GiveUpAfter = TimeSpan.Zero }, Later);

        }

        [TestCaseSource(nameof(LimitsOfTheOperator))]
        [Description("RFC 5321 §4.5.4.1: \"Retries continue until the message is transmitted or the sender gives up\"; \"The parameters to the retry algorithm MUST be configurable\" - the operator's MaxRetries and GiveUpAfter hold for a recipient refused for now, whatever became of the other recipients")]
        public async Task A_recipient_refused_for_now_for_the_last_time_is_bounced(Func<QueueProcessorConfig> Config, String[] To)
        {

            var run = await RelayPartly(ByName, Config(), To);

            Assert.Multiple(() => {
                Assert.That(run.Attempts[Later], Is.EqualTo(1),  "not tried after the last attempt" + run.Explain());
                Assert.That(run.Waiting,         Is.Empty,       "and not waiting for another"      + run.Explain());
                Assert.That(run.Reports.Count(report => report.MessageContent.Contains($"Final-Recipient: rfc822; {Later}")),
                                                 Is.EqualTo(1),  "the sender learns of it, once"    + run.Explain());
            });

        }

        #endregion

    }

}
