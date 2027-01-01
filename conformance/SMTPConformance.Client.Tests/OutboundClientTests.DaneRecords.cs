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
    /// Which TLSA records of an RRset authenticate the next hop: of several digests of one usage and
    /// selector the strongest (RFC 7672 §5, RFC 7671 §9), and none whose association data cannot be
    /// what it says it is (RFC 6698 §4.1).
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// The association data of a certificate for a selector - 0 the certificate, 1 its public key
        /// - and a matching type: 0 as it is, 1 SHA-256, 2 SHA-512 (RFC 6698 §2.1).
        /// </summary>
        private static Byte[] Association(X509Certificate2 Certificate, Int32 Selector, Int32 MatchingType)
        {

            var selected = Selector == 0
                               ? Certificate.RawData
                               : Certificate.PublicKey.ExportSubjectPublicKeyInfo();

            return MatchingType switch {
                       0 => selected,
                       1 => SHA256.HashData(selected),
                       _ => SHA512.HashData(selected)
                   };

        }

        /// <summary>
        /// A record as RFC 7671 writes it - "3 1 1" - for the certificate of the next hop ("3 1 1"),
        /// or with "!" before it for another certificate.
        /// </summary>
        private static (Int32, Int32, Int32, Byte[]) TlsaRecord(String Text, X509Certificate2 NextHop, X509Certificate2 Another)
        {
            var numbers = Text.TrimStart('!').Split(' ').Select(Int32.Parse).ToArray();
            return (numbers[0], numbers[1], numbers[2], Association(Text.StartsWith('!') ? Another : NextHop, numbers[1], numbers[2]));
        }

        private static String Explain(ScriptedSmtpServer Server, SignedLocalhost Zone)
            => Explain(Server) + "\n--- client log ---\n" + Zone.Log;

        #endregion


        #region N-11: the strongest digest of a usage and selector

        [TestCase("3 1 1, !3 1 2", TestName = "A public key that matches only the SHA-256 record beside one in SHA-512 is not accepted")]
        [TestCase("!3 1 2, 3 1 1", TestName = "A public key that matches only the SHA-256 record after one in SHA-512 is not accepted")]
        [TestCase("3 0 1, !3 0 2", TestName = "A certificate that matches only the SHA-256 record beside one in SHA-512 is not accepted")]
        [Description("RFC 7672 §5: \"SMTP clients and servers that implement this specification MUST comply with the requirements outlined in Section 9 of [RFC7671]\"; RFC 7671 §9: \"Clients SHOULD use digest algorithm agility when processing the peer's DANE TLSA records\", \"the client SHOULD process only any usable records with a matching type of Full(0) and the usable records whose digest algorithm is considered by the client to be the strongest among usable records with the given usage and selector\", and a client that prefers SHA2-512 \"SHOULD NOT accept keys that match only the weaker \"3 1 1\" record\"")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "N-11")]
        public async Task The_weaker_digest_of_a_usage_and_selector_does_not_authenticate(String Records)
        {

            var certificate = TestCertificate.CreateServerCertificate("whatever.test");
            var another     = TestCertificate.CreateServerCertificate("whatever.test");
            var script      = new SmtpServerScript { Certificate = certificate };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone  = new SignedLocalhost();
            zone.Tlsa(server.Port, [ .. Records.Split(", ").Select(record => TlsaRecord(record, certificate, another)) ]);

            var result = await SendWith(zone.ClientFor(server), Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), Explain(server, zone));
                Assert.That(script.Transactions, Is.Empty,                        Explain(server, zone));
            });

        }

        [TestCase("!3 1 1, 3 1 2", TestName = "A public key that matches the SHA-512 record beside one in SHA-256 is accepted (a guard for N-11)")]
        [TestCase("3 1 0, !3 1 2", TestName = "A public key that matches the full record beside one in SHA-512 is accepted (a guard for N-11)")]
        [TestCase("3 1 1, !3 0 2", TestName = "The digests of another selector do not count (a guard for N-11)")]
        [TestCase("3 1 1, !2 1 2", TestName = "The digests of another usage do not count (a guard for N-11)")]
        [TestCase("!3 1 1, 3 1 1", TestName = "Of two records with the same digest, either will do (a guard for N-11)")]
        [Description("RFC 7671 §9: the strongest digest \"among usable records with the given usage and selector\", and \"this protocol never avoids RRs with a DANE matching type of Full(0)\" - \"the client SHOULD accept a server public key that matches either the \"3 1 0\" record or the \"3 1 2\" record\"; §8 has two records of one digest during a key rollover")]
        [Property("Finding", "N-11")]
        public async Task The_strongest_digest_of_each_usage_and_selector_authenticates(String Records)
        {

            var certificate = TestCertificate.CreateServerCertificate("whatever.test");
            var another     = TestCertificate.CreateServerCertificate("whatever.test");
            var script      = new SmtpServerScript { Certificate = certificate };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone  = new SignedLocalhost();
            zone.Tlsa(server.Port, [ .. Records.Split(", ").Select(record => TlsaRecord(record, certificate, another)) ]);

            var result = await SendWith(zone.ClientFor(server), Envelope([ "you@outbound.test" ]), server);

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), Explain(server, zone));

        }

        [Test(Description = "RFC 7671 §9: \"Algorithm agility is to be applied after first discarding any unusable or malformed records (unsupported digest algorithm, or incorrect digest length)\" - a SHA-512 record of 20 octets does not put a SHA-256 record aside (a guard for N-11)")]
        [Property("Finding", "N-11")]
        public async Task A_malformed_record_with_a_stronger_digest_puts_no_other_aside()
        {

            var certificate = TestCertificate.CreateServerCertificate("whatever.test");
            var script      = new SmtpServerScript { Certificate = certificate };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone  = new SignedLocalhost();
            zone.Tlsa(server.Port, (3, 1, 1, Association(certificate, 1, 1)), (3, 1, 2, new Byte[20]));

            var result = await SendWith(zone.ClientFor(server), Envelope([ "you@outbound.test" ]), server);

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), Explain(server, zone));

        }

        #endregion


        #region N-12: association data that is malformed

        [TestCase(3, 1, 1, 20, TestName = "A SHA-256 record of 20 octets is unusable")]
        [TestCase(3, 1, 1, 64, TestName = "A SHA-256 record of 64 octets is unusable")]
        [TestCase(3, 1, 2, 32, TestName = "A SHA-512 record of 32 octets is unusable")]
        [TestCase(2, 1, 1, 31, TestName = "A DANE-TA record in SHA-256 of 31 octets is unusable")]
        [TestCase(3, 1, 0, 32, TestName = "A full record of a public key whose data is none is unusable")]
        [TestCase(3, 0, 0, 32, TestName = "A full record of a certificate whose data is none is unusable")]
        [Description("RFC 6698 §4.1: \"If the comparison data for a certificate is malformed, the certificate association MUST be considered unusable\" - a digest of another length than its algorithm has, 32 octets that are no certificate; RFC 7672 §2.2: with only unusable records, \"Any connection to the MTA MUST be made via TLS, but authentication is not required\"")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "N-12")]
        public async Task With_malformed_TLSA_records_alone_mail_goes_over_TLS(Int32 Usage, Int32 Selector, Int32 MatchingType, Int32 Octets)
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate("whatever.test") };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone = new SignedLocalhost();
            zone.Tlsa(server.Port, (Usage, Selector, MatchingType, [ .. Enumerable.Range(1, Octets).Select(i => (Byte) i) ]));

            var result = await SendWith(zone.ClientFor(server), Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,                              Is.EqualTo(SendStatus.Success), Explain(server, zone));
                Assert.That(script.Transactions.FirstOrDefault()?.Tls,  Is.True,                        Explain(server, zone));
            });

        }

        [Test(Description = "RFC 7672 §2.2.3: with secure TLSA records, usable or not, no mail without TLS - a malformed record still asks for it (a guard for N-12)")]
        [Property("Finding", "N-12")]
        public async Task With_malformed_TLSA_records_mail_still_needs_TLS()
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone = new SignedLocalhost();
            zone.Tlsa(server.Port, (3, 1, 1, new Byte[20]));

            var result = await SendWith(zone.ClientFor(server), Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), Explain(server, zone));
                Assert.That(script.Transactions, Is.Empty,                        Explain(server, zone));
            });

        }

        [Test(Description = "RFC 6698 §4.1: a malformed record is unusable, the others still count - beside one that does not match, the next hop is not authenticated (a guard for N-12)")]
        [Property("Finding", "N-12")]
        public async Task A_malformed_TLSA_record_does_not_set_the_others_aside()
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate("whatever.test") };
            await using var server = ScriptedSmtpServer.Start(script);
            using var zone = new SignedLocalhost();
            zone.Tlsa(server.Port,
                      (3, 1, 1, new Byte[20]),
                      (3, 1, 1, Association(TestCertificate.CreateServerCertificate("another.test"), 1, 1)));

            var result = await SendWith(zone.ClientFor(server), Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail), Explain(server, zone));
                Assert.That(script.Transactions, Is.Empty,                        Explain(server, zone));
            });

        }

        #endregion

    }

}
