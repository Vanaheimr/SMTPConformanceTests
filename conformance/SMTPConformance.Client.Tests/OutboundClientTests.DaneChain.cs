using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// DANE-TA(2) as RFC 6698 §2.1.1 defines it - "The target certificate MUST pass PKIX
    /// certification path validation, with any certificate matching the TLSA record considered to be
    /// a trust anchor for this certification path validation" - and the names of RFC 7672 §3.2.3;
    /// and an MX lookup whose answer does not validate (§2.1.2). The smart host smtp.localhost and
    /// the MX host mx.localhost are in the zone "localhost", signed for the test.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// Certificates for the DANE-TA tests: a root that is never sent, an anchor it issued - an
        /// intermediate, as a public CA's is, without a path length constraint -, and what is issued
        /// under the anchor.
        /// </summary>
        private sealed class AnchorChain
        {

            private static readonly DateTimeOffset now = DateTimeOffset.UtcNow;

            public X509Certificate2 Root    { get; }
            public X509Certificate2 Anchor  { get; }

            public AnchorChain()
            {
                var unique = Guid.NewGuid().ToString("N")[..12];
                Root   = Issue($"CN=DANE chain root {unique}",   null, Authority: true, NotBefore: now.AddDays(-30), NotAfter: now.AddDays(10));
                Anchor = Issue($"CN=DANE chain anchor {unique}", Root, Authority: true, NotBefore: now.AddDays(-29), NotAfter: now.AddDays(9));
            }

            /// <summary>
            /// A certificate: an authority (basic constraints cA TRUE), an end entity that says it is
            /// none (basic constraints cA FALSE), or a server certificate (serverAuth, no basic
            /// constraints) - issued by <paramref name="Issuer"/>, or self-signed, and signed by
            /// <paramref name="Signer"/> when given, whatever the issuer named; for another purpose
            /// than serverAuth, or for none named, with <paramref name="Purpose"/>.
            /// </summary>
            public static X509Certificate2 Issue(String             Subject,
                                                 X509Certificate2?  Issuer,
                                                 Boolean            Authority      = false,
                                                 Boolean            NoAuthority    = false,
                                                 String[]?          DnsNames       = null,
                                                 IPAddress[]?       IpAddresses    = null,
                                                 DateTimeOffset?    NotBefore      = null,
                                                 DateTimeOffset?    NotAfter       = null,
                                                 RSA?               Signer         = null,
                                                 String?            Purpose        = "1.3.6.1.5.5.7.3.1")
            {

                using var key = RSA.Create(2048);
                var request   = new CertificateRequest(Subject, key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);

                if (Authority)
                {
                    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, false, 0, true));
                    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
                }
                else if (NoAuthority)
                {
                    request.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
                    request.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyCertSign, true));
                }
                else if (Purpose is not null)
                    request.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension([ new Oid(Purpose) ], false));

                request.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(request.PublicKey, false));

                if (Issuer is not null)
                    request.CertificateExtensions.Add(X509AuthorityKeyIdentifierExtension.CreateFromCertificate(Issuer, true, false));

                if (DnsNames is { Length: > 0 } || IpAddresses is { Length: > 0 })
                {
                    var names = new SubjectAlternativeNameBuilder();
                    foreach (var name in DnsNames ?? [])
                        names.AddDnsName(name);
                    foreach (var address in IpAddresses ?? [])
                        names.AddIpAddress(address);
                    request.CertificateExtensions.Add(names.Build());
                }

                var notBefore = NotBefore ?? now.AddDays(-1);
                var notAfter  = NotAfter  ?? now.AddDays(7);

                using var certificate = Issuer is null
                                            ? request.CreateSelfSigned(notBefore, notAfter)
                                            : request.Create(Issuer.SubjectName,
                                                             X509SignatureGenerator.CreateForRSA(Signer ?? Issuer.GetRSAPrivateKey()!, RSASignaturePadding.Pkcs1),
                                                             notBefore, notAfter, RandomNumberGenerator.GetBytes(8));

                using var withKey = certificate.HasPrivateKey ? X509CertificateLoader.LoadPkcs12(certificate.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable)
                                                              : certificate.CopyWithPrivateKey(key);

                return X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null, X509KeyStorageFlags.Exportable);

            }

            /// <summary>
            /// The certificate as the server sends it: without its private key.
            /// </summary>
            public static X509Certificate2 Public(X509Certificate2 Certificate)
                => X509CertificateLoader.LoadCertificate(Certificate.RawData);

        }

        /// <summary>
        /// A message through the smart host smtp.localhost, whose DANE-TA(2) record is the anchor:
        /// the server presents <paramref name="Server"/> and the certificates <paramref name="Chain"/>.
        /// </summary>
        private static async Task<(SendResult Result, SmtpServerScript Script, String Explanation)> SendUnderAnchor(X509Certificate2           Anchor,
                                                                                                                   X509Certificate2           Server,
                                                                                                                   params X509Certificate2[]  Chain)
        {

            var script = new SmtpServerScript { Certificate = Server, CertificateChain = [ .. Chain.Select(AnchorChain.Public) ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone = new DaneZone();
            zone.Host(Expanded);
            zone.Tlsa(Expanded, server.Port, TLSA_CertificateUsage.DANE_TA, Anchor);

            var result = await SendWith(zone.SmartHostClient(Expanded, server), Envelope([ "you@outbound.test" ]), server);

            return (result, script, $"{result.Status} {result.ResponseCode} {result.ResponseText}" + Explain(server, script, zone));

        }

        private static void Refused((SendResult Result, SmtpServerScript Script, String Explanation) Sent, String Why)
            => Assert.Multiple(() => {
                   Assert.That(Sent.Result.Status,   Is.EqualTo(SendStatus.TempFail), Why + ": " + Sent.Explanation);
                   Assert.That(Sent.Script.Transactions, Is.Empty,                    "nothing is handed over: " + Sent.Explanation);
               });

        private static void Accepted((SendResult Result, SmtpServerScript Script, String Explanation) Sent)
            => Assert.Multiple(() => {
                   Assert.That(Sent.Result.Status,                           Is.EqualTo(SendStatus.Success), Sent.Explanation);
                   Assert.That(Sent.Script.Transactions.Select(t => t.Tls),  Is.EqualTo(new[] { true }),     Sent.Explanation);
               });

        #endregion


        #region The certification path from the trust anchor (RFC 6698 §2.1.1)

        [Test(Description = "RFC 6698 §2.1.1: DANE-TA(2) - \"The target certificate MUST pass PKIX certification path validation, with any certificate matching the TLSA record considered to be a trust anchor\"; RFC 5280 §6.1.3 (a)(1): \"The signature on the certificate can be verified\" - a certificate that names the anchor as its issuer, with the anchor's key identifier, but signed with another key, the anchor sent along")]
        [Property("Finding", "N-8")]
        public async Task DANE_TA_refuses_a_certificate_the_anchor_did_not_sign()
        {

            var chain   = new AnchorChain();
            using var forger = RSA.Create(2048);
            var forged  = AnchorChain.Issue($"CN={Expanded}", chain.Anchor, DnsNames: [ Expanded ], Signer: forger);

            Refused(await SendUnderAnchor(chain.Anchor, forged, chain.Anchor), "the anchor did not sign the certificate");

        }


        [Test(Description = "RFC 6698 §2.1.1, RFC 5280 §6.1.3 (a)(2): \"The certificate validity period includes the current time\" - under DANE-TA(2) the expiration date of the server certificate counts; RFC 7672 §3.1.1 sets it aside for DANE-EE(3) alone")]
        [Property("Finding", "N-8")]
        public async Task DANE_TA_refuses_an_expired_certificate()
        {

            var chain   = new AnchorChain();
            var expired = AnchorChain.Issue($"CN={Expanded}", chain.Anchor, DnsNames: [ Expanded ],
                                            NotBefore: DateTimeOffset.UtcNow.AddDays(-10), NotAfter: DateTimeOffset.UtcNow.AddDays(-1));

            Refused(await SendUnderAnchor(chain.Anchor, expired, chain.Anchor), "the certificate has expired");

        }


        [Test(Description = "RFC 6698 §2.1.1, RFC 5280 §6.1.4 (k): \"verify that the certificate is a CA certificate (as specified in a basicConstraints extension ...)\" - between the anchor and the server certificate a certificate whose basic constraints say it is no authority")]
        [Property("Finding", "N-8")]
        public async Task DANE_TA_refuses_a_path_through_a_certificate_that_is_no_authority()
        {

            var chain  = new AnchorChain();
            var middle = AnchorChain.Issue($"CN=DANE chain end entity {Guid.NewGuid():N}", chain.Anchor, NoAuthority: true);
            var leaf   = AnchorChain.Issue($"CN={Expanded}", middle, DnsNames: [ Expanded ]);

            Refused(await SendUnderAnchor(chain.Anchor, leaf, middle, chain.Anchor), "a certificate that is no authority issued the server certificate");

        }


        [Test(Description = "RFC 6698 §2.1.1: \"any certificate matching the TLSA record considered to be a trust anchor\" - a server certificate issued by an authority under the anchor, the authority and the anchor sent along, is accepted; a guard for N-8")]
        [Property("Finding", "N-8")]
        public async Task DANE_TA_accepts_a_path_through_an_authority_under_the_anchor()
        {

            var chain  = new AnchorChain();
            var middle = AnchorChain.Issue($"CN=DANE chain authority {Guid.NewGuid():N}", chain.Anchor, Authority: true);
            var leaf   = AnchorChain.Issue($"CN={Expanded}", middle, DnsNames: [ Expanded ]);

            Accepted(await SendUnderAnchor(chain.Anchor, leaf, middle, chain.Anchor));

        }


        [Test(Description = "RFC 6698 §2.1.1: the anchor of the TLSA record has to be on the certification path - sent along, but not the issuer of the server certificate, it authenticates nothing; a guard for N-8")]
        [Property("Finding", "N-8")]
        public async Task DANE_TA_refuses_a_certificate_of_another_authority_with_the_anchor_sent_along()
        {

            var chain   = new AnchorChain();
            var other   = new AnchorChain();
            var leaf    = AnchorChain.Issue($"CN={Expanded}", other.Anchor, DnsNames: [ Expanded ]);

            Refused(await SendUnderAnchor(chain.Anchor, leaf, other.Anchor, chain.Anchor), "the anchor did not issue the certificate");

        }

        #endregion

        #region The names of the server certificate (RFC 7672 §3.2.3)

        [Test(Description = "RFC 7672 §3.2.3: \"SMTP clients MUST support wildcards that match the first label of the reference identifier, with the remaining labels matching verbatim\" - a DNS-ID *.localhost for smtp.localhost; a guard")]
        public async Task DANE_TA_accepts_a_wildcard_for_the_first_label()
        {

            var chain = new AnchorChain();
            var leaf  = AnchorChain.Issue("CN=wildcard", chain.Anchor, DnsNames: [ "*.localhost" ]);

            Accepted(await SendUnderAnchor(chain.Anchor, leaf, chain.Anchor));

        }


        [Test(Description = "RFC 7672 §3.2.3: \"The wildcard character must be the entire first label of the DNS-ID or CN-ID. Thus, \"*.example.com\" is valid, while \"smtp*.example.com\" and \"*smtp.example.com\" are not\" - a DNS-ID smtp*.localhost for smtp.localhost; a guard")]
        public async Task DANE_TA_refuses_a_wildcard_that_is_part_of_a_label()
        {

            var chain = new AnchorChain();
            var leaf  = AnchorChain.Issue("CN=partial wildcard", chain.Anchor, DnsNames: [ "smtp*.localhost" ]);

            Refused(await SendUnderAnchor(chain.Anchor, leaf, chain.Anchor), "a wildcard is the entire first label");

        }


        [Test(Description = "RFC 7672 §3.2.3: \"if the server certificate contains a Subject Alternative Name extension [RFC5280] with at least one DNS-ID [RFC6125], then only the DNS-IDs are matched against the client's reference identifiers\" - CN smtp.localhost, DNS-ID another.test; a guard")]
        public async Task DANE_TA_does_not_match_the_common_name_of_a_certificate_with_DNS_IDs()
        {

            var chain = new AnchorChain();
            var leaf  = AnchorChain.Issue($"CN={Expanded}", chain.Anchor, DnsNames: [ "another.test" ]);

            Refused(await SendUnderAnchor(chain.Anchor, leaf, chain.Anchor), "with a DNS-ID the CN-ID does not count");

        }


        [TestCase(false, TestName = "DANE-TA matches the common name of a certificate without subject alternative names")]
        [TestCase(true,  TestName = "DANE-TA matches the common name of a certificate whose subject alternative names are no DNS-IDs")]
        [Description("RFC 7672 §3.2.3: \"The CN-ID [RFC6125] is only considered when no DNS-IDs are present\" - CN smtp.localhost, and no subject alternative name or only an IP address")]
        public async Task DANE_TA_matches_the_common_name_of_a_certificate_without_DNS_IDs(Boolean IpAddressOnly)
        {

            var chain = new AnchorChain();
            var leaf  = AnchorChain.Issue($"CN={Expanded}", chain.Anchor, IpAddresses: IpAddressOnly ? [ IPAddress.Loopback ] : null);

            Accepted(await SendUnderAnchor(chain.Anchor, leaf, chain.Anchor));

        }

        #endregion

        #region An MX lookup whose answer does not validate (RFC 7672 §2.1.2)

        [Test(Description = "RFC 7672 §2.1.2: \"When a DNS lookup failure (an error, \"bogus\", or \"indeterminate\", as defined above) prevents an SMTP client from determining which SMTP server or servers it should connect to, message delivery MUST be delayed. This naturally includes, for example, the case when a \"bogus\" or \"indeterminate\" response is encountered during MX resolution\" - an MX record of next.localhost in the signed zone whose signature is of another record")]
        [Property("Finding", "N-9")]
        public async Task A_bogus_MX_lookup_delays_delivery()
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate("mx.localhost") };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone = new DaneZone();
            zone.Host("mx.localhost");
            zone.BogusMx("next.localhost", "mx.localhost");
            zone.NoTlsa("mx.localhost", server.Port);

            var result = await SendWith(MxClient(zone.Dns, (UInt16) server.Port, zone.Config), Envelope([ "you@next.localhost" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), $"{result.Status} {result.ResponseCode} {result.ResponseText}" + Explain(server, script, zone));
                Assert.That(script.Transactions, Is.Empty,                        "nothing is handed over" + Explain(server, script, zone));
            });

        }


        [Test(Description = "RFC 7672 §2.2.1: \"If the MX RRset is \"insecure\" and DANE TLS is not mandatory, the SMTP client is free to use pre-DANE opportunistic TLS (possibly even cleartext)\" - an unsigned MX record outside the signed zone, and an MX host without TLSA records; a guard for N-9")]
        [Property("Finding", "N-9")]
        public async Task An_insecure_MX_lookup_does_not_delay_delivery()
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate("mx.localhost") };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone = new DaneZone();
            zone.Host("mx.localhost");
            zone.Dns.Answer("outbound.test", DNSResourceRecordTypes.MX,
                            new MX(DomainName.Parse("outbound.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), 10, DomainName.Parse("mx.localhost")));
            zone.NoTlsa("mx.localhost", server.Port);

            var result = await SendWith(MxClient(zone.Dns, (UInt16) server.Port, zone.Config), Envelope([ "you@outbound.test" ]), server);

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), $"{result.Status} {result.ResponseCode} {result.ResponseText}" + Explain(server, script, zone));

        }

        #endregion

    }

}
