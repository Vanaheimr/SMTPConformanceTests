using System.Net.Security;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class SubmissionClientTests
    {

        [TestCase("mail.hermod.test",           "mail.hermod.test")]
        [TestCase("mail.hermod.test.",          "mail.hermod.test")]
        [TestCase("MAIL.Hermod.Test",           "mail.hermod.test")]
        [TestCase("xn--bcher-kva.hermod.test",  "xn--bcher-kva.hermod.test")]
        [TestCase("127.0.0.1",                  "")]
        [Description("RFC 6066 §3: \"The hostname is represented as a byte string using ASCII encoding without a trailing dot\"; \"Literal IPv4 and IPv6 addresses are not permitted in \"HostName\"\" - what the submission client names in the handshake, and that the certificate of that name is the one it expects (RFC 9525 §6)")]
        public async Task The_name_of_the_server_goes_into_the_handshake(String Host, String Name)
        {

            var script              = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(Name.Length > 0 ? Name : "127.0.0.1") };
            await using var server  = ScriptedSmtpServer.Start(script);
            var dns                 = new StubDnsClient();

            foreach (var name in new[] { "mail.hermod.test", "xn--bcher-kva.hermod.test" })
                dns.Answer(name, DNSResourceRecordTypes.A, new A(DomainName.Parse(name), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Localhost));

            SslPolicyErrors? errors = null;

            using var client        = new SMTPSubmissionClient(
                                          DomainName.Parse(Host),
                                          IPPort.Parse(server.Port),
                                          LocalDomain:                 "client.example",
                                          UseTLS:                      TLSUsage.STARTTLS,
                                          RemoteCertificateValidator:  (_, _, _, _, policyErrors) => { errors = policyErrors; return TLSValidationResult.Success(); },
                                          ConnectionTimeout:           TimeSpan.FromSeconds(10),
                                          CommandTimeout:              TimeSpan.FromSeconds(10),
                                          DNSClient:                   dns
                                      );

            var result = await client.SendWithResult(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.That(result.Status, Is.EqualTo(MailSentStatus.ok), $"{String.Join(", ", dns.Queries)}\n{server.Transcript}");

            // SslStream gives the name of the client hello in U-labels; here it is as it was sent.
            var sent = script.ServerNames.Single() is { Length: > 0 } serverName
                           ? new System.Globalization.IdnMapping().GetAscii(serverName).ToLowerInvariant()
                           : "";

            Assert.Multiple(() => {
                Assert.That(sent,                                                                  Is.EqualTo(Name),  "the name in the handshake");
                Assert.That(errors!.Value.HasFlag(SslPolicyErrors.RemoteCertificateNameMismatch),  Is.False,          $"the certificate for \"{Name}\" is the one of {Host}: {errors}");
            });

        }

    }

}
