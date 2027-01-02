using System.Net;
using System.Net.Sockets;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class SubmissionClientTests
    {

        #region Pipelining and the TCP window (C-40)

        [TestCase(10)]
        // Linux takes up to 4 MB into the buffer of a connection that nobody reads from: these are 6.
        [TestCase(30_000, Category = TestCategories.KnownIssue)]
        [Description("RFC 2920 §3.1: \"If nonblocking operation is not supported, however, client SMTP implementations MUST also check the TCP window size and make sure that each group of commands fits entirely within the window. [...] Failure to perform this check can lead to deadlock conditions\" - a server that answers each command as it reads it, with a small window, and a client with many recipients")]
        [Property("Finding", "C-40")]
        public async Task A_group_of_commands_larger_than_the_window_is_sent(Int32 NumberOfRecipients)
        {

            // Windows of 4K octets, as the RFC has them: set before the connection is there.
            using var listener = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Server.ReceiveBufferSize  = 4096;
            listener.Server.SendBufferSize     = 4096;
            listener.Start();

            var recipients = 0;
            var accepted   = false;

            var server = Task.Run(async () => {

                using var tcp     = await listener.AcceptTcpClientAsync();
                var       stream  = tcp.GetStream();
                using var reader  = new StreamReader(stream, Encoding.ASCII);

                Task Reply(String text) => stream.WriteAsync(Encoding.ASCII.GetBytes(text + "\r\n")).AsTask();

                await Reply("220 small.test ESMTP");

                while (await reader.ReadLineAsync() is { } line)
                {

                    switch (line.Split(' ')[0])
                    {
                        case "EHLO":  await Reply("250-small.test\r\n250 PIPELINING");  break;
                        case "RCPT":  recipients++;
                                      await Reply("250 2.1.5 " + new String('x', 90));  break;
                        case "DATA":  await Reply("354 go ahead");
                                      while (await reader.ReadLineAsync() is { } data && data != ".") { }
                                      accepted = true;
                                      await Reply("250 2.0.0 queued");                   break;
                        case "QUIT":  await Reply("221 bye");                            return;
                        default:      await Reply("250 2.0.0 ok");                       break;
                    }

                }

            });

            using var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"),
                                                        IPPort.Parse((UInt16) ((IPEndPoint) listener.LocalEndpoint).Port),
                                                        LocalDomain:        "client.example",
                                                        UseTLS:             TLSUsage.NoTLS,
                                                        ConnectionTimeout:  TimeSpan.FromSeconds(10),
                                                        CommandTimeout:     TimeSpan.FromSeconds(10));

            var mail   = Message("hello").Mail!;
            var to     = EMailAddressList.Create([ .. Enumerable.Range(0, NumberOfRecipients).
                                                       Select(i => new EMailAddress(SimpleEMailAddress.Parse($"{new String('r', 50)}{i}@{new String('d', 60)}.{new String('e', 60)}.example"))) ]);

            var result = await client.Send(new EMailEnvelop(new EMailAddress(SimpleEMailAddress.Parse("app@client.example")), to, mail), NumberOfRetries: 0);

            listener.Stop();
            await Task.WhenAny(server, Task.Delay(5000));

            Assert.Multiple(() => {
                Assert.That(result,      Is.EqualTo(MailSentStatus.ok), $"the server had read {recipients} of {NumberOfRecipients} RCPT commands");
                Assert.That(accepted,    Is.True);
                Assert.That(recipients,  Is.EqualTo(NumberOfRecipients));
            });

        }

        #endregion

    }

}
