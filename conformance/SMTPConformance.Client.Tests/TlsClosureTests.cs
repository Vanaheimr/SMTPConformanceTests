using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// How the two clients end a TLS connection (RFC 8446 §6.1, RFC 5246 §7.2.1).
    /// </summary>
    [TestFixture]
    public sealed class TlsClosureTests
    {

        private static EMailEnvelop Message
            => new (EMail.Parse([
                        "From: app@client.example",
                        "To: you@scripted.test",
                        "Subject: the end of TLS",
                        "",
                        "hello"
                    ]));


        public static IEnumerable<TestCaseData> Clients()
        {

            yield return new TestCaseData(false).SetName("A client ends TLS with an alert: the submission client").
                                                 SetProperty("Finding", "C-38").
                                                 SetCategory(TestCategories.KnownIssue);

            yield return new TestCaseData(true). SetName("A client ends TLS with an alert: the relay").
                                                 SetProperty("Finding", "O-58").
                                                 SetCategory(TestCategories.KnownIssue);

        }


        [TestCaseSource(nameof(Clients))]
        [Description("RFC 8446 §6.1: \"Each party MUST send a \"close_notify\" alert before closing its write side of the connection, unless it has already sent some error alert\" - after QUIT and its reply, as after anything else")]
        public async Task A_client_ends_tls_with_an_alert(Boolean Relay)
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate() };
            var ended  = new TaskCompletionSource<(Boolean Alert, String Records)>(TaskCreationOptions.RunContinuationsAsynchronously);

            await using var server = ScriptedSmtpServer.Start(async session => {
                                         await script.RunAsync(session);
                                         // To the end of the connection: what the client sends after QUIT.
                                         try   { await session.ReadLineAsync(TimeSpan.FromSeconds(10)); }
                                         catch { }
                                         ended.TrySetResult((session.Records?.EndsWithAnAlert == true, session.Records?.ToString() ?? ""));
                                     });

            if (Relay)
                await new MailSender(new CapturingMailQueue(),
                                     new CapturingLogger(),
                                     new SMTPOutboundClient(new SmtpOutboundConfig {
                                                                LocalHostname               = "relay.hermod.test",
                                                                SmartHost                   = "127.0.0.1",
                                                                SmartHostPort               = IPPort.Parse(server.Port),
                                                                RemoteCertificateValidator  = (_, _, _, _) => true
                                                            },
                                                            null,
                                                            new StubDnsClient(),
                                                            new CapturingLogger())).SendDirectAsync(Message);
            else
            {
                using var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"),
                                                            IPPort.Parse(server.Port),
                                                            LocalDomain:                 "client.example",
                                                            UseTLS:                      TLSUsage.STARTTLS,
                                                            RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success());
                await client.Send(Message, NumberOfRetries: 0);
            }

            var (alert, records) = await ended.Task.WaitAsync(TimeSpan.FromSeconds(30));

            Assert.Multiple(() => {
                Assert.That(script.Transactions.Count(transaction => transaction.Tls), Is.EqualTo(1), "the message went over TLS\n" + server.Transcript);
                Assert.That(alert, Is.True, records + "\n" + server.Transcript);
            });

        }

    }

}
