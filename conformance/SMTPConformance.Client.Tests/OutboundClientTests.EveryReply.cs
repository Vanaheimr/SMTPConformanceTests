using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class OutboundClientTests
    {

        [TestCase("")]
        [TestCase("PIPELINING")]
        [TestCase("CHUNKING")]
        [TestCase("PIPELINING CHUNKING")]
        [Description("RFC 5321 §3.3, §4.2.1: of a message for three recipients each is delivered, tried again or given up as the server answered for it - the reply to MAIL for all of them, the one to its RCPT for one, those to DATA and to the message for who was accepted. \"message data MUST NOT be sent unless a 354 reply is received\" - every combination of replies, with and without PIPELINING and CHUNKING")]
        public async Task Each_recipient_has_the_outcome_the_server_answered(String Extensions)
        {

            var extensions  = Extensions.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var wrong       = new ConcurrentQueue<String>();
            var cases       = EveryReply.All(WithData: !extensions.Contains("CHUNKING")).ToArray();

            await Parallel.ForEachAsync(cases, new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (replies, _) => {

                var script               = replies.Script(extensions);
                await using var nextHop  = ScriptedSmtpServer.Start(script);
                var result               = await SendWith(ClientFor(nextHop), Envelope(EveryReply.Recipients), nextHop);

                var expected  = replies.Decisive.Select(code => (code / 100) switch { 2 => SendStatus.Success, 4 => SendStatus.TempFail, _ => SendStatus.PermFail }).ToArray();
                var outcomes  = EveryReply.Recipients.Select(to => result.Recipients.SingleOrDefault(outcome => outcome.Recipient == to)?.Status ?? result.Status).ToArray();
                var codes     = EveryReply.Recipients.Select(to => result.Recipients.SingleOrDefault(outcome => outcome.Recipient == to)?.Code   ?? result.ResponseCode).ToArray();
                var data      = script.Transactions.Any(transaction => transaction.DataLines.Count > 0 || transaction.UsedBdat);

                if (!outcomes.SequenceEqual(expected) || !codes.SequenceEqual(replies.Decisive) || data != replies.HasData)
                    wrong.Enqueue($"{replies}: {String.Join("/", outcomes)} {String.Join("/", codes)}, data {data}");

            });

            Assert.That(cases,  Has.Length.GreaterThan(80));
            Assert.That(wrong,  Is.Empty, String.Join("\n", wrong.Take(20)));

        }


        [Test(Description = "RFC 5321 §3.3, §4.2.1, §4.5.4.1, §6.1: after one attempt for a message to three recipients, who was refused for good is in the report to the sender, who was refused for now waits in the queue, and who got the message is in neither - every combination of replies")]
        public async Task Each_recipient_is_reported_or_waits_as_the_server_answered()
        {

            var wrong  = new ConcurrentQueue<String>();
            var cases  = EveryReply.All(WithData: true).Where(replies => replies.Data == 354 || replies.End == 250).ToArray();

            await Parallel.ForEachAsync(cases, new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (replies, _) => {

                await using var nextHop  = ScriptedSmtpServer.Start(replies.Script([ "PIPELINING", "ENHANCEDSTATUSCODES" ]));
                await using var relay    = await new RetryRelay(nextHop, NoRateLimit()).StartAsync();

                await relay.SendAsync(Envelope(EveryReply.Recipients));

                QueuedMail[] Messages() => [ .. relay.Queue.Queued.Where(mail => mail.EnvelopeFrom.Length > 0) ];
                QueuedMail[] Reports () => [ .. relay.Queue.Queued.Where(mail => mail.EnvelopeFrom.Length == 0) ];

                String[] Of(Int32 Class) => [ .. EveryReply.Recipients.Where((_, i) => replies.Decisive[i] / 100 == Class).Order() ];

                String[] Waiting () => [ .. Messages().Where     (mail => mail.Status is not (QueueItemStatus.Delivered or QueueItemStatus.Failed)).SelectMany(mail => mail.EnvelopeTo).Order() ];
                String[] Reported() => [ .. Reports ().SelectMany(mail => mail.MessageContent.Split("\r\n")).
                                                       Where     (line => line.StartsWith("Final-Recipient: rfc822;", StringComparison.OrdinalIgnoreCase)).
                                                       Select    (line => line[24..].Trim()).Order() ];

                Boolean AsExpected() => Waiting().SequenceEqual(Of(4)) && Reported().SequenceEqual(Of(5));

                // Until it is so - and then it stays so.
                var clock = System.Diagnostics.Stopwatch.StartNew();
                while (clock.Elapsed < TimeSpan.FromSeconds(5) && !(AsExpected() && Messages().All(mail => mail.Status is not (QueueItemStatus.Pending or QueueItemStatus.Processing))))
                    await Task.Delay(20);
                await Task.Delay(100);

                if (!AsExpected())
                    wrong.Enqueue($"{replies}: waiting {String.Join(", ", Waiting())}; reported {String.Join(", ", Reported())}");

            });

            Assert.That(cases,  Has.Length.GreaterThan(80));
            Assert.That(wrong,  Is.Empty, String.Join("\n", wrong.Order().Take(20)));

        }

    }

}
