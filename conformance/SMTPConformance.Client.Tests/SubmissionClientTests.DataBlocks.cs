using System.Net;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// How the submission client sends the text of a message after DATA.
    /// </summary>
    public sealed partial class SubmissionClientTests
    {

        /// <summary>
        /// A relay on the way to a server that counts what the client sends.
        /// </summary>
        private sealed class CountingRelay : IAsyncDisposable
        {

            private readonly TcpListener listener = new (System.Net.IPAddress.Loopback, 0);
            private readonly Task        relaying;
            private          Int64       octets;

            public UInt16 Port    => (UInt16) ((IPEndPoint) listener.LocalEndpoint).Port;
            public Int64  Octets  => Interlocked.Read(ref octets);

            public CountingRelay(UInt16 ServerPort)
            {
                listener.Start();
                relaying = RelayAsync(ServerPort);
            }

            private async Task RelayAsync(UInt16 ServerPort)
            {

                using var client  = await listener.AcceptTcpClientAsync();
                using var server  = new TcpClient();
                await server.ConnectAsync(System.Net.IPAddress.Loopback, ServerPort);

                async Task Copy(NetworkStream From, NetworkStream To, Boolean Count)
                {
                    var buffer = new Byte[16 * 1024];
                    Int32 read;
                    while ((read = await From.ReadAsync(buffer)) > 0)
                    {
                        if (Count)
                            Interlocked.Add(ref octets, read);
                        await To.WriteAsync(buffer.AsMemory(0, read));
                    }
                }

                await Task.WhenAny(Copy(client.GetStream(), server.GetStream(), true),
                                   Copy(server.GetStream(), client.GetStream(), false));

            }

            public async ValueTask DisposeAsync()
            {
                listener.Stop();
                try { await relaying; } catch (Exception e) when (e is IOException or SocketException or ObjectDisposedException) { }
            }

        }


        private static async Task<(Int64 OctetsSent, Int64 OctetsOfText, KeepingLoggers Loggers)> SendLines(Boolean Chunking, Int32 Lines)
        {

            var script = new SmtpServerScript {
                             Certificate  = TestCertificate.CreateServerCertificate(),
                             Extensions   = Chunking ? [ "PIPELINING", "8BITMIME", "CHUNKING" ] : [ "PIPELINING", "8BITMIME" ]
                         };

            await using var server = ScriptedSmtpServer.Start(script);
            await using var relay  = new CountingRelay(server.Port);

            var text          = String.Concat(Enumerable.Range(1, Lines).Select(i => $"line {i:00000} of it\r\n"));
            var loggers       = new KeepingLoggers();

            using (var client = new SMTPSubmissionClient(
                                    DomainName.Parse("127.0.0.1"),
                                    IPPort.Parse(relay.Port),
                                    LocalDomain:                 "client.example",
                                    UseTLS:                      TLSUsage.STARTTLS,
                                    RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                    ConnectionTimeout:           TimeSpan.FromSeconds(10),
                                    CommandTimeout:              TimeSpan.FromSeconds(10),
                                    LoggerFactory:               loggers
                                ))
            {
                var result = await client.SendWithResult(Message(text), NumberOfRetries: 0);
                Assert.That(result.Status, Is.EqualTo(MailSentStatus.ok), Explain(server));
            }

            return (relay.Octets, text.Length, loggers);

        }


        [TestCase(false, Category = TestCategories.KnownIssue, TestName = "A message goes out in blocks, not line by line: after DATA")]
        [TestCase(true,                                        TestName = "A message goes out in blocks, not line by line: as BDAT")]
        [Property("Finding", "C-54")]
        [Description("No requirement: RFC 5321 §4.5.3.2.5 speaks of a \"TCP SEND call transmitting a chunk of data\". Each line of a message was one, and so a record of TLS and a packet of its own: a list of short lines is twice as long on the wire, and is sent as slowly as so many packets are")]
        public async Task A_message_goes_out_in_blocks(Boolean Chunking)
        {

            var (sent, text, _) = await SendLines(Chunking, 3_000);

            Assert.That((Double) sent / text, Is.InRange(1.0, 1.25), $"{sent} octets on the wire for a text of {text}");

        }


        [TestCase(false, Category = TestCategories.KnownIssue, TestName = "The text of a message is not in the log: after DATA")]
        [TestCase(true,                                        TestName = "The text of a message is not in the log: as BDAT")]
        [Property("Finding", "C-55")]
        [Description("No requirement. Who turns the trace of the client on gets every command of the session - and, each as a command, every line of every message: what it says, and a log as long as the mail")]
        public async Task The_text_of_a_message_is_not_in_the_log(Boolean Chunking)
        {

            var (_, _, loggers) = await SendLines(Chunking, 3);

            Assert.Multiple(() => {
                Assert.That(loggers.Lines.Where(line => line.Contains("MAIL FROM")),     Is.Not.Empty,  "the commands are in the log");
                Assert.That(loggers.Lines.Where(line => line.Contains("line 00002 of")), Is.Empty,      "the message is not");
            });

        }

    }

}
