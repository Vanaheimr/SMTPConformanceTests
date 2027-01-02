using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What the submission client sends to a server of TLS 1.2 with one cipher suite alone (RFC 9325).
    /// The server is made of BouncyCastle: SslStream cannot be told on Windows which it takes.
    /// </summary>
    public sealed partial class SubmissionClientTests
    {

        #region (class) OneSuiteServer

        private sealed class OneSuiteServer(Int32 Suite, X509Certificate2 Certificate) : DefaultTlsServer(new BcTlsCrypto(new SecureRandom()))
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

        #endregion

        /// <summary>
        /// The commands the submission client, with a login and implicit TLS, sends to a server that
        /// has this cipher suite alone.
        /// </summary>
        private static async Task<List<String>> CommandsInside(Int32 Suite)
        {

            using var certificate  = TestCertificate.CreateServerCertificate();
            using var listener     = new TcpListener(System.Net.IPAddress.Loopback, 0);
            listener.Start();

            var commands = new List<String>();

            var serving = Task.Run(() => {
                try
                {

                    using var tcp = listener.AcceptTcpClient();
                    tcp.ReceiveTimeout = tcp.SendTimeout = 10_000;

                    var protocol = new TlsServerProtocol(tcp.GetStream());
                    protocol.Accept(new OneSuiteServer(Suite, certificate));

                    using var reader  = new StreamReader(protocol.Stream, Encoding.ASCII);
                    void Say(String Line) => protocol.Stream.Write(Encoding.ASCII.GetBytes(Line + "\r\n"));

                    Say("220 one.suite.test ESMTP");

                    while (reader.ReadLine() is { } line)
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

            using var client = new SMTPSubmissionClient(
                                   DomainName.Parse("127.0.0.1"),
                                   IPPort.Parse((UInt16) ((IPEndPoint) listener.LocalEndpoint).Port),
                                   Login:                       "alice",
                                   Password:                    "correct horse battery staple",
                                   LocalDomain:                 "client.example",
                                   UseTLS:                      TLSUsage.TLSSocket,
                                   RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                   ConnectionTimeout:           TimeSpan.FromSeconds(10),
                                   CommandTimeout:              TimeSpan.FromSeconds(10)
                               );

            await client.SendWithResult(Message("hello"), NumberOfRetries: 0);
            client.Dispose();
            await serving.WaitAsync(TimeSpan.FromSeconds(15));

            return commands;

        }


        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "C-48")]
        [Description("RFC 9325 §3.1.1: \"Implementations MUST support TLS 1.2\" - a submission server of TLS 1.2, with the cipher suite §4.2 recommends first, is signed in to")]
        public async Task The_submission_client_signs_in_to_a_server_of_TLS_1_2()
        {
            Assert.That((await CommandsInside(CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256)).Where(line => line.StartsWith("AUTH")), Is.Not.Empty);
        }

        [Test]
        [Property("Finding", "C-48")]
        [Description("A guard for C-48, and for what it is with TLS 1.2. RFC 9325 §4.1: \"Implementations SHOULD NOT negotiate cipher suites based on RSA key transport, a.k.a. \"static RSA\"\" - who gets the key of the server one day reads the password in every session recorded before")]
        public async Task No_password_in_a_session_with_RSA_key_transport()
        {
            Assert.That((await CommandsInside(CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256)).Where(line => line.StartsWith("AUTH")), Is.Empty);
        }

    }

}
