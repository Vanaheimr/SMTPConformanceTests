using System.Collections.Concurrent;
using System.Net;
using System.Net.Security;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// Whose certificate it is, under an MTA-STS policy (RFC 8461 §4.2): what its subjectAltName says,
    /// not its subject.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region M-12: a certificate that names its host in the common name only

        /// <summary>
        /// A certificate with the common name and the subjectAltName given: DNS names, and addresses.
        /// </summary>
        private static X509Certificate2 CertificateNamed(String CommonName, params String[] AlternativeNames)
        {

            using var rsa = RSA.Create(2048);

            var request = new CertificateRequest($"CN={CommonName}", rsa, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, false));
            request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment, false));
            request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid("1.3.6.1.5.5.7.3.1") ], false));

            if (AlternativeNames.Length > 0)
            {

                var names = new SubjectAlternativeNameBuilder();

                foreach (var name in AlternativeNames)
                    if (IPAddress.TryParse(name, out var address))
                        names.AddIpAddress(address);
                    else
                        names.AddDnsName(name);

                request.CertificateExtensions.Add(names.Build());

            }

            using var certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5), DateTimeOffset.UtcNow.AddDays(7));

            return X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

        }

        /// <summary>
        /// A message through the smart host "localhost", whose MTA-STS policy is in the mode given, and
        /// whose certificate the operator's own CA vouches for: its chain is set aside, its name is not.
        /// </summary>
        private static async Task<(SendResult Result, IReadOnlyList<TlsRptEvent> Events, String Explanation)> SendUnderPolicy(String Mode, X509Certificate2 Certificate)
        {

            var script  = new SmtpServerScript { Certificate = Certificate };
            await using var server = ScriptedSmtpServer.Start(script);

            var dns     = new StubDnsClient();
            MtaStsPolicyHost.Announce(dns, "localhost", "v=STSv1; id=20270101;");

            var events  = new ConcurrentQueue<TlsRptEvent>();
            var log     = new CapturingLogger();
            var client  = new SMTPOutboundClient(ConfigFor(server) with {
                                                     SmartHost                   = "localhost",
                                                     RemoteCertificateValidator  = OwnCaNameChecked,
                                                     MtaStsHttpHandler           = new MtaStsPolicyHost("localhost") { Policy = $"version: STSv1\r\nmode: {Mode}\r\nmx: localhost\r\nmax_age: 604800\r\n" }
                                                 },
                                                 null, dns, log, events.Enqueue);

            var result  = await SendWith(client, Envelope([ "you@outbound.test" ]), server);

            return (result, [ .. events ], $"{result.Status} {result.ResponseCode} {result.ResponseText}\nevents: {String.Join(", ", events)}\n--- client log ---\n{log}");

        }

        private const String RFC8461_4_2 = "RFC 8461 §4.2: \"The certificate MUST have a subject alternative name (SAN) [RFC5280] with a DNS-ID [RFC6125] matching the hostname\"; RFC 9525 §2: \"The Common Name RDN MUST NOT be used to identify a service because it is not strongly typed\"";

        [TestCase("localhost",  "",           false,  Category = TestCategories.KnownIssue)]
        [TestCase("localhost",  "127.0.0.1",  false,  Category = TestCategories.KnownIssue)]
        [TestCase("localhost",  "mx.test",    false)]
        [TestCase("localhost",  "localhost",  true)]
        [TestCase("mx.test",    "localhost",  true)]
        [Description(RFC8461_4_2 + " - under an enforced policy, a mail goes to a host whose certificate has the name in its subjectAltName, and to no other")]
        [Property("Finding", "M-12")]
        public async Task Under_an_enforced_policy_the_subjectAltName_names_the_host(String CommonName, String AlternativeName, Boolean Delivered)
        {

            var (result, _, explanation) = await SendUnderPolicy("enforce", CertificateNamed(CommonName, AlternativeName.Length > 0 ? [ AlternativeName ] : []));

            Assert.That(result.Status, Is.EqualTo(Delivered ? SendStatus.Success : SendStatus.TempFail), explanation);

        }

        [TestCase("",           "certificate-host-mismatch",  Category = TestCategories.KnownIssue)]
        [TestCase("localhost",  null)]
        [Description(RFC8461_4_2 + "; RFC 8460 §4.3.1: \"certificate-host-mismatch\" is for an MX hostname that \"does not match any identities listed in the subject alternative name\" - in testing mode the mail is delivered, and the session reported as one of these")]
        [Property("Finding", "M-12")]
        public async Task In_testing_mode_a_certificate_without_subjectAltName_is_reported(String AlternativeName, String? FailureType)
        {

            var (result, events, explanation) = await SendUnderPolicy("testing", CertificateNamed("localhost", AlternativeName.Length > 0 ? [ AlternativeName ] : []));

            Assert.Multiple(() => {
                Assert.That(result.Status,                      Is.EqualTo(SendStatus.Success),         explanation);
                Assert.That(events.Select(e => e.FailureType),  Is.EqualTo(new[] { FailureType }),      explanation);
            });

        }

        #endregion

    }

}
