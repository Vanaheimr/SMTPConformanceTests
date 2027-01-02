using System.Diagnostics;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// Many at once: sessions with the server, entries in its file queue, deliveries of the relay.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        [TestCase(0,  TestName = "Every message of many sessions at once is relayed once and whole")]
        [TestCase(30, TestName = "Every message of many sessions at once is relayed once and whole, when the next hop refuses three recipients of ten for now")]
        [Description("RFC 5321 §6.1: a server that answers 250 after the data \"is accepting responsibility for delivering or relaying the message\" - each of many, taken and passed on at the same time: none lost, none twice, none with a line of another")]
        public async Task Every_message_of_many_sessions_at_once_is_relayed_once_and_whole(Int32 PercentRefused)
        {

            const Int32 Sessions = 12, Messages = 10;

            var script = new SmtpServerScript {
                             RcptReply = _ => Random.Shared.Next(100) < PercentRefused ? "451 4.3.0 Try again later" : "250 2.1.5 Ok"
                         };
            await using var nextHop  = ScriptedSmtpServer.Start(script);
            await using var hermod   = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions {
                                                 WithFileQueue        = true,
                                                 RequireAuthForRelay  = false,
                                                 RateLimits           = new RateLimitConfig {
                                                                            MaxTotalConnections           = 1000,
                                                                            MaxConnectionsPerIp           = 1000,
                                                                            MaxConnectionsPerIpPerMinute  = 1000,
                                                                            MaxMessagesPerIpPerHour       = 10000
                                                                        }
                                             });

            var logger     = new CapturingLogger();
            var processor  = new QueueProcessor(hermod.FileQueue!, ClientFor(nextHop),
                                                new BounceHandler(new SMTPServerConfig { Hostname = "relay.hermod.test" }, hermod.FileQueue!, logger),
                                                NoRateLimit() with { RetryIntervals = [ TimeSpan.FromMilliseconds(200) ], MaxRetries = 100 }, logger);

            await processor.StartAsync();

            // Of one line up to some hundred, with dots at their beginning; each names its message.
            static String[] BodyOf(Int32 Session, Int32 Message)
            {
                var random = new Random(1000 * Session + Message);
                return [ .. Enumerable.Range(0, random.Next(1, 300)).
                                       Select(line => $"{new String('.', random.Next(0, 3))}{Session}/{Message}/{line} {new String('x', random.Next(0, 900))}") ];
            }

            await Parallel.ForEachAsync(Enumerable.Range(0, Sessions), new ParallelOptions { MaxDegreeOfParallelism = Sessions }, async (session, _) => {

                var (client, greeting) = await RawSmtpClient.ConnectAndGreetAsync(hermod.Host, hermod.MtaPort);
                await using var __ = client;

                await client.EhloAsync();

                for (var message = 0; message < Messages; message++)
                {

                    await client.CommandAsync("MAIL FROM:<app@client.example>");
                    await client.CommandAsync("RCPT TO:<you@outbound.test>");
                    await client.CommandAsync("RCPT TO:<me@outbound.test>");

                    // Each message is written to the disk before the 250. What is asked here is that it
                    // is, not how fast: RFC 5321 §4.5.3.2.6 has a client wait ten minutes for this reply.
                    var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("app@client.example", "you@outbound.test", $"load-{session}-{message}-", BodyOf(session, message)),
                                                            TimeSpan.FromMinutes(2));

                    Assert.That(final?.Code, Is.EqualTo(250), client.Transcript.ToString());

                }

            });

            // As long as another one arrives now and then: how many a minute it takes is a matter of
            // the machine, and a message that is lost never comes.
            var sinceTheLast = Stopwatch.StartNew();
            for (var known = Count(); known < 2 * Sessions * Messages && sinceTheLast.Elapsed < TimeSpan.FromSeconds(60);)
            {

                await Task.Delay(200);
                hermod.FileQueue!.SignalRetryCheck();

                if (Count() is var count && count > known)
                {
                    known = count;
                    sinceTheLast.Restart();
                }

            }

            await Task.Delay(500);      // a second copy
            await processor.StopAsync();
            await processor.DisposeAsync();
            await nextHop.WhenIdleAsync();

            Int32 Count()
            {
                lock (script.Transactions)
                    return script.Transactions.Where(transaction => transaction.DataLines.Count > 0).Sum(transaction => transaction.TakenRcptLines.Count);
            }

            var arrived = script.Transactions.
                              Where   (transaction => transaction.DataLines.Count > 0).
                              Select  (transaction => (transaction.TakenRcptLines,
                                                       Lines: transaction.DataLines.Select(line => line.Latin1).Select(line => line.StartsWith('.') ? line[1..] : line).ToArray())).
                              ToLookup(copy => Regex.Match(String.Join("\n", copy.Lines), @"load-\d+-\d+-").Value);

            var wrong = new List<String>();

            for (var session = 0; session < Sessions; session++)
                for (var message = 0; message < Messages; message++)
                {

                    var copies      = arrived[$"load-{session}-{message}-"].ToArray();
                    var recipients  = copies.SelectMany(copy => copy.TakenRcptLines).Select(line => Regex.Match(line, "<([^@]*)@").Groups[1].Value).Order().ToArray();

                    if (!recipients.SequenceEqual([ "me", "you" ]))
                        wrong.Add($"{session}/{message}: for {String.Join(", ", recipients)}");

                    if (copies.Any(copy => !copy.Lines.SkipWhile(line => line.Length > 0).Skip(1).SequenceEqual(BodyOf(session, message))))
                        wrong.Add($"{session}/{message}: another body");

                }

            Assert.That(wrong, Is.Empty, String.Join("\n", logger.Lines.Where(line => line.Contains("Error") || line.Contains("Warning")).Take(20)));

        }

    }

}
