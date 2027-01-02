using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 §5.1: how many of the hosts a domain names are tried for one message; RFC 9325 §4.1:
    /// what the relay signs in with to a smart host of TLS 1.2.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region O-69: a domain with more hosts than a sender has time for

        [TestCase( 2)]
        [TestCase(60, Category = TestCategories.KnownIssue)]
        [Property("Finding", "O-69")]
        [Description("RFC 5321 §5.1: \"the SMTP client MUST be able to try (and retry) each of the relevant addresses in this list in order, until a delivery attempt succeeds. However, there MAY also be a configurable limit on the number of alternate addresses that can be tried. In any case, the SMTP client SHOULD try at least two addresses\" - whoever owns a domain decides how many that are: without a limit ten messages for a domain of hundreds of addresses that do not answer keep all ten deliveries of a relay for hours")]
        public async Task The_hosts_tried_for_one_message_are_limited(Int32 Hosts)
        {

            var script = new SmtpServerScript { Greeting = "421 4.3.2 Not now" };
            await using var server = ScriptedSmtpServer.Start(script);

            var dns = new StubDnsClient();
            dns.Answer("outbound.test", DNSResourceRecordTypes.MX,
                       [ .. Enumerable.Range(1, Hosts).Select(i => new MX(DomainName.Parse("outbound.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), (UInt16) i, DomainName.Parse($"mx{i}.outbound.test"))) ]);

            for (var i = 1; i <= Hosts; i++)
                dns.Answer($"mx{i}.outbound.test", DNSResourceRecordTypes.A,
                           new A(DomainName.Parse($"mx{i}.outbound.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), org.GraphDefined.Vanaheimr.Hermod.IPv4Address.Parse("127.0.0.1")));

            var log     = new CapturingLogger();
            var client  = new SMTPOutboundClient(WithMxPort(new SmtpOutboundConfig { LocalHostname = "relay.hermod.test", ConnectTimeoutMs = 3_000, ReadTimeoutMs = 10_000, WriteTimeoutMs = 3_000 }, server.Port),
                                                 null, dns, log);

            var result  = await SendWith(client, Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,           Is.EqualTo(SendStatus.TempFail),              log.ToString());
                Assert.That(server.Sessions.Count,   Is.GreaterThanOrEqualTo(2),                   "two are tried at least");
                Assert.That(server.Sessions.Count,   Is.LessThanOrEqualTo(Math.Min(Hosts, 20)),    $"and not all {Hosts}");
            });

        }

        #endregion

        #region O-71: a relay that is the best host under another of its names

        [TestCase("127.0.0.1", 10, "127.0.0.2", 20, SendStatus.PermFail, 0, Category = TestCategories.KnownIssue)]
        [TestCase("127.0.0.2", 10, "127.0.0.1", 20, SendStatus.Success,  1)]
        [TestCase("127.0.0.2", 10, "127.0.0.3", 20, SendStatus.Success,  1)]
        [Property("Finding", "O-71")]
        [Description("RFC 5321 §5.1: \"The relay host MUST then inspect the list for any of the names or addresses by which it might be known in mail transactions. If a matching record is found, all records at that preference level and higher-numbered ones MUST be discarded from consideration. If there are no records left at that point, it is an error condition, and the message MUST be returned as undeliverable\" - here relay.hermod.test has the address 127.0.0.1, and the domain names that host as mail.outbound.test: delivered there, the message comes back, until a server counts its hops")]
        public async Task A_host_with_the_address_of_the_relay_is_the_relay(String First, Int32 FirstPreference, String Second, Int32 SecondPreference, SendStatus Expected, Int32 Sessions)
        {

            static A AddressOf(String Name, String Address)
                => new (DomainName.Parse(Name), DNSQueryClasses.IN, TimeSpan.FromHours(1), org.GraphDefined.Vanaheimr.Hermod.IPv4Address.Parse(Address));

            static MX Exchanger(Int32 Preference, String Name)
                => new (DomainName.Parse("outbound.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), (UInt16) Preference, DomainName.Parse(Name));

            // On every address of the loopback network, so that each of the hosts answers.
            await using var server = ScriptedSmtpServer.Start(new SmtpServerScript(), IPAddress.Any);

            var dns = new StubDnsClient();
            dns.Answer("outbound.test",          DNSResourceRecordTypes.MX, Exchanger(FirstPreference, "mail.outbound.test"), Exchanger(SecondPreference, "backup.outbound.test"));
            dns.Answer("mail.outbound.test",     DNSResourceRecordTypes.A,  AddressOf("mail.outbound.test",   First));
            dns.Answer("backup.outbound.test",   DNSResourceRecordTypes.A,  AddressOf("backup.outbound.test", Second));
            dns.Answer("relay.hermod.test",      DNSResourceRecordTypes.A,  AddressOf("relay.hermod.test",    "127.0.0.1"));

            var log     = new CapturingLogger();
            var client  = new SMTPOutboundClient(WithMxPort(new SmtpOutboundConfig { LocalHostname = "relay.hermod.test", ConnectTimeoutMs = 3_000, ReadTimeoutMs = 10_000, WriteTimeoutMs = 3_000 }, server.Port),
                                                 null, dns, log);

            var result  = await SendWith(client, Envelope([ "you@outbound.test" ]), server);

            Assert.Multiple(() => {
                Assert.That(result.Status,          Is.EqualTo(Expected), log.ToString());
                Assert.That(server.Sessions.Count,  Is.EqualTo(Sessions));
            });

        }

        #endregion

        #region P-10: a smart host of TLS 1.2 with RSA key transport alone

        private sealed class SmartHostOfOneSuite(Int32 Suite, X509Certificate2 Certificate) : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
        {

            private BcTlsCrypto                                       Bc     => (BcTlsCrypto) Crypto;
            private Org.BouncyCastle.Crypto.AsymmetricKeyParameter    Key    => PrivateKeyFactory.CreateKey(Certificate.GetRSAPrivateKey()!.ExportPkcs8PrivateKey());
            private Certificate                                       Chain  => new ([ new BcTlsCertificate(Bc, Certificate.RawData) ]);

            protected override Int32[]           GetSupportedCipherSuites() => [ Suite ];
            protected override ProtocolVersion[] GetSupportedVersions()     => ProtocolVersion.TLSv12.Only();

            protected override TlsCredentialedDecryptor GetRsaEncryptionCredentials()
                => new BcDefaultTlsCredentialedDecryptor(Bc, Chain, Key);

            protected override TlsCredentialedSigner GetRsaSignerCredentials()
                => new BcDefaultTlsCredentialedSigner(new TlsCryptoParameters(m_context), Bc, Key, Chain, SignatureAndHashAlgorithm.rsa_pss_rsae_sha256);

        }


        [TestCase(CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,  true,   TestName = "The relay signs in to a smart host of TLS 1.2 with forward secrecy")]
        [TestCase(CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,        false,  TestName = "The relay gives no password to a smart host of TLS 1.2 with RSA key transport", Category = TestCategories.KnownIssue)]
        [Property("Finding", "P-10")]
        [Description("RFC 9325 §4.1: \"Implementations SHOULD NOT negotiate cipher suites based on RSA key transport, a.k.a. \"static RSA\"\" - who gets the key of the server one day reads the password in every session recorded before. On Windows; OpenSSL, as .NET uses it, has no such suite to offer")]
        public async Task The_password_goes_to_a_smart_host_in_a_session_with_forward_secrecy_only(Int32 Suite, Boolean SignsIn)
        {

            using var certificate  = TestCertificate.CreateServerCertificate("localhost");
            using var listener     = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();

            var commands = new List<String>();

            // EHLO, STARTTLS, and the handshake on the same connection: nothing may be read ahead of it.
            static String? ReadLine(Stream Stream)
            {
                var line = new StringBuilder();
                for (Int32 octet; (octet = Stream.ReadByte()) >= 0;)
                {
                    if (octet == '\n')
                        return line.ToString().TrimEnd('\r');
                    line.Append((Char) octet);
                }
                return null;
            }

            var serving = Task.Run(() => {
                try
                {

                    using var tcp = listener.AcceptTcpClient();
                    tcp.ReceiveTimeout = tcp.SendTimeout = 10_000;

                    Stream stream = tcp.GetStream();
                    void Say(String Line) => stream.Write(Encoding.ASCII.GetBytes(Line + "\r\n"));

                    Say("220 one.suite.test ESMTP");
                    ReadLine(stream);
                    Say("250-one.suite.test\r\n250 STARTTLS");
                    ReadLine(stream);
                    Say("220 2.0.0 Ready to start TLS");

                    var protocol = new TlsServerProtocol(tcp.GetStream());
                    protocol.Accept(new SmartHostOfOneSuite(Suite, certificate));
                    stream = protocol.Stream;

                    while (ReadLine(stream) is { } line)
                    {
                        commands.Add(line);
                        Say(line.Split(' ')[0].ToUpperInvariant() switch {
                                "EHLO" => "250-one.suite.test\r\n250 AUTH PLAIN",
                                "QUIT" => "221 2.0.0 Bye",
                                _      => "535 5.7.8 No"
                            });
                    }

                }
                // No session: no version or no cipher suite in common.
                catch (IOException) { }
            });

            var log     = new CapturingLogger();
            var client  = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                     LocalHostname               = "relay.hermod.test",
                                                     SmartHost                   = "localhost",
                                                     SmartHostPort               = org.GraphDefined.Vanaheimr.Hermod.IPPort.Parse((UInt16) ((IPEndPoint) listener.LocalEndpoint).Port),
                                                     SmartHostUsername           = "relay-user",
                                                     SmartHostPassword           = "relay-secret",
                                                     ConnectTimeoutMs            = 3_000,
                                                     ReadTimeoutMs               = 30_000,
                                                     WriteTimeoutMs              = 3_000,
                                                     RemoteCertificateValidator  = OwnCaNameChecked
                                                 },
                                                 null, new StubDnsClient(), log);

            await SendWith(client, Envelope([ "you@outbound.test" ]));
            await serving.WaitAsync(TimeSpan.FromSeconds(30));

            Assert.That(commands.Any(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase)), Is.EqualTo(SignsIn), $"{String.Join('\n', commands)}\n--- client log ---\n{log}");

        }

        #endregion

    }

}
