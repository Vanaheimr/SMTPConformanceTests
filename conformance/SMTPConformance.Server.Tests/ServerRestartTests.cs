using NUnit.Framework;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// A server that is started again after it was stopped.
    /// </summary>
    [TestFixture]
    public sealed class ServerRestartTests
    {

        private static async Task<Int32> Greeting(HermodSmtpServerFixture Server)
        {
            await using var client = await RawSmtpClient.ConnectAsync("127.0.0.1", (UInt16) Server.Server.MtaEndPoints[0].Port);
            return (await client.TryReadReplyAsync(TimeSpan.FromSeconds(5)))?.Code ?? 0;
        }


        [Test(Description = "RFC 5321 §4.3.1: \"One important reply is the connection greeting. Normally, a receiver will send a 220 \"Service ready\" reply when the connection is completed\"; §4.5.3.2.1 gives a client five minutes to wait for it. A server that was stopped and is started again binds its ports and says it is waiting for connections - and serves nobody: a client that connects hears nothing. That it cannot be started again would be an answer, too: an exception")]
        [Property("Finding", "S-125")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_server_that_is_started_again_greets_or_says_that_it_cannot()
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new());

            Assert.That(await Greeting(server), Is.EqualTo(220), "before");

            await server.Server.Stop();

            try
            {
                _ = server.Server.Start();
            }
            catch (InvalidOperationException)
            {
                Assert.Pass("It says that it cannot be started again.");
            }

            Assert.That(await Greeting(server), Is.EqualTo(220), server.Log.ToString());

        }


        [Test(Description = "The guard for S-125: a server that was stopped takes no connection any more")]
        [Property("Finding", "S-125")]
        public async Task A_server_that_was_stopped_does_not_listen()
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new());
            await server.Server.Stop();

            Assert.That(async () => await Greeting(server), Throws.InstanceOf<System.Net.Sockets.SocketException>());

        }

    }

}
