using System.Diagnostics;
using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §4.5.3.2.7: a client that sends commands and never reads a reply. Once the buffers
    /// on both sides are full the server waits for it - not for ever.
    /// </summary>
    [TestFixture]
    public sealed class UnreadRepliesTests
    {

        private const String RFC5321_4_5_3_2_7 = "RFC 5321 §4.5.3.2.7: \"An SMTP server SHOULD have a timeout of at least 5 minutes while it is awaiting the next command from the sender\"; §4.5.3.2: \"An SMTP client MUST provide a timeout mechanism\" - of the server's writes no RFC says anything: it is a limit of its own that a session which makes no progress ends";

        private static readonly RateLimitConfig OneConnectionEach = new() {
                                                                        WhitelistedIps                = [],
                                                                        MaxConnectionsPerIp           = 1,
                                                                        MaxConnectionsPerIpPerMinute  = 10000,
                                                                        MaxInvalidCommands            = 1_000_000
                                                                    };

        /// <summary>
        /// A client that sends HELP, whose replies are long, until nothing more goes out for a while:
        /// the server has stopped reading, since its replies are not read.
        /// </summary>
        private static async Task<TcpClient> ConnectAndNeverRead(HermodSmtpServerFixture Server)
        {

            var client = new TcpClient { ReceiveBufferSize = 4096, SendBufferSize = 4096 };
            await client.ConnectAsync(Server.Host, Server.MtaPort);

            var stream  = client.GetStream();
            var help    = Encoding.ASCII.GetBytes("EHLO client.example\r\n" + String.Concat(Enumerable.Repeat("HELP\r\n", 10_000)));
            var rounds  = 0;

            while (true)
            {
                var write = stream.WriteAsync(help).AsTask();
                if (await Task.WhenAny(write, Task.Delay(TimeSpan.FromSeconds(1))) != write)
                {
                    _ = write.ContinueWith(ended => ended.Exception, TaskScheduler.Default);
                    return client;
                }
                await write;
                Assert.That(++rounds, Is.LessThan(5_000), "the server stops reading at some time");
            }

        }


        [Test(Description = RFC5321_4_5_3_2_7)]
        [Property("Finding", "S-119")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_client_that_never_reads_a_reply_does_not_keep_its_session()
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { RateLimits = OneConnectionEach, SessionTimeout = TimeSpan.FromSeconds(2) });
            using var silent       = await ConnectAndNeverRead(server);

            // Its session is over when the one connection an address may have is free again.
            var started = Stopwatch.StartNew();
            SmtpReply? greeting = null;

            while (started.Elapsed < TimeSpan.FromSeconds(12) && greeting?.Code != 220)
            {
                await Task.Delay(500);
                var (client, first) = await server.ConnectMtaAsync();
                greeting = first;
                await client.DisposeAsync();
            }

            Assert.That(greeting?.Code, Is.EqualTo(220), $"the session of the client that reads nothing has ended\n--- server log ---\n{String.Join('\n', server.Log.Lines.TakeLast(20))}");

        }


        [Test(Description = RFC5321_4_5_3_2_7 + " - nor does it keep the server from stopping")]
        [Property("Finding", "S-119")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_client_that_never_reads_a_reply_does_not_keep_the_server_from_stopping()
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { RateLimits = OneConnectionEach });
            using var silent       = await ConnectAndNeverRead(server);

            var stop = server.Server.Stop();

            Assert.That(await Task.WhenAny(stop, Task.Delay(TimeSpan.FromSeconds(15))), Is.SameAs(stop),
                        $"Stop returns\n--- server log ---\n{String.Join('\n', server.Log.Lines.TakeLast(20))}");

        }


        [Test(Description = RFC5321_4_5_3_2_7 + " - a client that is slow to read, and reads, has every one of its replies: a guard for S-119")]
        [Property("Finding", "S-119")]
        public async Task A_client_that_reads_slowly_has_every_reply()
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { RateLimits = OneConnectionEach, SessionTimeout = TimeSpan.FromSeconds(2) });

            using var client = new TcpClient { ReceiveBufferSize = 4096 };
            await client.ConnectAsync(server.Host, server.MtaPort);

            const Int32 Commands = 60_000;

            var stream    = client.GetStream();
            var sending   = stream.WriteAsync(Encoding.ASCII.GetBytes("EHLO client.example\r\n" + String.Concat(Enumerable.Repeat("HELP\r\n", Commands)) + "QUIT\r\n")).AsTask();
            var received  = new StringBuilder();
            var buffer    = new Byte[64 * 1024];

            // Nothing is read for a second at a time, six times: longer than the timeout, all in all.
            for (var i = 0; i < 6; i++)
            {
                await Task.Delay(1000);
                received.Append(Encoding.ASCII.GetString(buffer, 0, await stream.ReadAsync(buffer)));
            }

            for (Int32 read; (read = await stream.ReadAsync(buffer).AsTask().WaitAsync(TimeSpan.FromSeconds(20))) > 0;)
                received.Append(Encoding.ASCII.GetString(buffer, 0, read));

            await sending;

            var replies = received.ToString().Split("\r\n", StringSplitOptions.RemoveEmptyEntries);

            Assert.Multiple(() => {
                Assert.That(replies.Count(line => line.StartsWith("214", StringComparison.Ordinal)), Is.EqualTo(Commands), "every HELP has its reply");
                Assert.That(replies[^1],                                                             Does.StartWith("221"));
            });

        }

    }

}
