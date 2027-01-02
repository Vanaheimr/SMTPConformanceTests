using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// A server that cannot accept - out of file descriptors, or its listening socket closed by
    /// whoever handed it over - waits before it tries again, and serves its other ports meanwhile.
    /// </summary>
    [TestFixture]
    public sealed class AcceptLoopTests
    {

        private static Socket Listening()
        {
            var socket = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
            socket.Bind(new IPEndPoint(IPAddress.Loopback, 0));
            socket.Listen();
            return socket;
        }


        [Test(Description = "No RFC: a listening socket handed over (InheritedMtaSockets) is its owner's, who may close it while the server runs. Every accept fails at once from then on, as it does for a process out of file descriptors: the server does not spend a processor and its log on that")]
        [Property("Finding", "S-120")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_socket_that_accepts_nothing_any_more_does_not_keep_the_server_busy()
        {

            using var socket       = Listening();
            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { InheritedMtaSockets = [ socket ] });

            var before = server.Log.Lines.Count;
            socket.Close();

            await Task.Delay(1000);

            var lines = server.Log.Lines.Skip(before).ToArray();

            Assert.Multiple(() => {
                Assert.That(lines.Length,  Is.LessThan(50),   "lines in the log after one second, the last: " + lines.LastOrDefault());
                Assert.That(lines,         Is.Not.Empty,      "it is said once at least");
            });

        }


        [Test(Description = "The guard for S-120: a socket handed over is accepted on, and the submission port is served after it was closed")]
        [Property("Finding", "S-120")]
        public async Task The_other_ports_are_served_after_a_handed_over_socket_was_closed()
        {

            using var socket       = Listening();
            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { InheritedMtaSockets = [ socket ] });

            var (first, greeting) = await server.ConnectMtaAsync();
            await first.DisposeAsync();
            socket.Close();

            var (second, submission) = await server.ConnectSubmissionAsync();
            await second.DisposeAsync();

            Assert.Multiple(() => {
                Assert.That(greeting.Code,    Is.EqualTo(220), "on the socket handed over");
                Assert.That(submission.Code,  Is.EqualTo(220), "on the submission port, after it was closed");
            });

        }

    }

}
