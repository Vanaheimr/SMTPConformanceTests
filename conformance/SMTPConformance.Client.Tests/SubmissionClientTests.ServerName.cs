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

        #region C-49: a server with an IPv6 address

        [TestCase("AAAA",   Category = TestCategories.KnownIssue, TestName = "A submission server with an AAAA record alone is reached")]
        [TestCase("A",                                            TestName = "A submission server with an A record alone is reached (a guard)")]
        [TestCase("A AAAA",                                       TestName = "A submission server with an A and an AAAA record is reached (a guard)")]
        [Description("RFC 6540 §2: \"New and updated IP networking implementations should support IPv4 and IPv6 coexistence (dual-stack), but must not require IPv4 for proper and complete function\" - the client as it is made when nobody says anything of IPv4 or IPv6. With both, it may take either: the server listens on the address of the A record then")]
        [Property("Finding", "C-49")]
        public async Task The_server_is_reached_at_the_addresses_it_has(String Records)
        {

            var script              = new SmtpServerScript();
            await using var server  = ScriptedSmtpServer.Start(script, Records == "AAAA" ? System.Net.IPAddress.IPv6Loopback : System.Net.IPAddress.Loopback);
            var dns                 = new StubDnsClient();

            if (Records.Split(' ').Contains("A"))
                dns.Answer("mail.hermod.test", DNSResourceRecordTypes.A,    new A   (DomainName.Parse("mail.hermod.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Localhost));

            if (Records.Split(' ').Contains("AAAA"))
                dns.Answer("mail.hermod.test", DNSResourceRecordTypes.AAAA, new AAAA(DomainName.Parse("mail.hermod.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv6Address.Localhost));

            using var client        = new SMTPSubmissionClient(
                                          DomainName.Parse("mail.hermod.test"),
                                          IPPort.Parse(server.Port),
                                          LocalDomain:        "client.example",
                                          UseTLS:             TLSUsage.NoTLS,
                                          ConnectionTimeout:  TimeSpan.FromSeconds(10),
                                          CommandTimeout:     TimeSpan.FromSeconds(10),
                                          DNSClient:          dns
                                      );

            var result = await client.SendWithResult(Message("hello"), NumberOfRetries: 0);

            Assert.That(result.Status, Is.EqualTo(MailSentStatus.ok), $"{String.Join(", ", dns.Queries)}\n{server.Transcript}");

        }

        #endregion

        [Test(Description = "RFC 4954 §14: \"if the certificate verification fails, the client MUST NOT attempt to authenticate using the SASL PLAIN mechanism\" - the submission client without a validator of its user's")]
        public async Task The_submission_client_gives_no_password_to_a_server_nobody_vouches_for()
        {

            var script              = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate("mail.hermod.test"), AuthMechanisms = [ "PLAIN" ] };
            await using var server  = ScriptedSmtpServer.Start(script);
            var dns                 = new StubDnsClient();
            dns.Answer("mail.hermod.test", DNSResourceRecordTypes.A, new A(DomainName.Parse("mail.hermod.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Localhost));

            using var client        = new SMTPSubmissionClient(
                                          DomainName.Parse("mail.hermod.test"),
                                          IPPort.Parse(server.Port),
                                          Login:              "alice",
                                          Password:           "correct horse battery staple",
                                          LocalDomain:        "client.example",
                                          UseTLS:             TLSUsage.STARTTLS,
                                          ConnectionTimeout:  TimeSpan.FromSeconds(10),
                                          CommandTimeout:     TimeSpan.FromSeconds(10),
                                          DNSClient:          dns
                                      );

            var result = await client.SendWithResult(Message("hello"), NumberOfRetries: 0);

            lock (script.Commands)
                Assert.Multiple(() => {
                    Assert.That(result.Status,                                                     Is.Not.EqualTo(MailSentStatus.ok));
                    Assert.That(script.Commands.Where(command => command.Line.StartsWith("AUTH")), Is.Empty);
                });

        }

    }

}
