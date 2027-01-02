using System.Net.Sockets;

using NUnit.Framework;

using Org.BouncyCastle.Security;
using Org.BouncyCastle.Tls;
using Org.BouncyCastle.Tls.Crypto.Impl.BC;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Tls.Tests
{

    /// <summary>
    /// Which cipher suites of TLS 1.2 the server agrees to on its submission port with implicit
    /// TLS, where passwords are sent (RFC 9325 §4.1, §4.2). The client is the one of BouncyCastle:
    /// SslStream cannot be told on Windows which cipher suites it offers.
    /// </summary>
    [TestFixture]
    public sealed class CipherSuiteTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true };


        #region (class) Client

        private sealed class Client(Int32[] Suites) : DefaultTlsClient(new BcTlsCrypto(new SecureRandom()))
        {

            private sealed class AnyServer : TlsAuthentication
            {
                public void             NotifyServerCertificate(TlsServerCertificate ServerCertificate) { }
                public TlsCredentials?  GetClientCredentials   (CertificateRequest   CertificateRequest) => null;
            }

            public Int32?   Chosen          { get; private set; }

            public Boolean  EncryptThenMac  { get; private set; }

            protected override Int32[]           GetSupportedCipherSuites() => Suites;
            protected override ProtocolVersion[] GetSupportedVersions()     => ProtocolVersion.TLSv12.Only();
            public    override TlsAuthentication GetAuthentication()        => new AnyServer();

            public override void NotifyHandshakeComplete()
            {
                base.NotifyHandshakeComplete();
                Chosen          = m_context.SecurityParameters.CipherSuite;
                EncryptThenMac  = m_context.SecurityParameters.IsEncryptThenMac;
            }

        }

        #endregion

        /// <summary>
        /// The cipher suite of a session with the server - one in which it sends its greeting - and
        /// whether it has encrypt-then-MAC (RFC 7366), or null when there is no such session.
        /// </summary>
        private async Task<(Int32 Suite, Boolean EncryptThenMac)?> Negotiate(params Int32[] Suites)
        {

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(Server.Host, Server.ImplicitTlsPort);
            tcp.ReceiveTimeout = tcp.SendTimeout = 10_000;

            var client    = new Client(Suites);
            var protocol  = new TlsClientProtocol(tcp.GetStream());

            try
            {

                await Task.Run(() => protocol.Connect(client));

                using var reader = new StreamReader(protocol.Stream);

                return await Task.Run(reader.ReadLine) is not null
                           ? (client.Chosen!.Value, client.EncryptThenMac)
                           : null;

            }
            // An alert, or - as SChannel has it - a connection closed without one.
            catch (IOException)
            {
                return null;
            }

        }

        private static String NameOf(Int32 Suite)
            => typeof(CipherSuite).GetFields().Single(field => field.Name.StartsWith("TLS_") && (Int32) field.GetRawConstantValue()! == Suite).Name;


        #region T-27: RSA key transport, and CBC mode without encrypt-then-MAC

        // What the operating system's TLS has by itself: SChannel agrees to all of them and knows no
        // encrypt-then-MAC, .NET on OpenSSL has no RSA key transport and does encrypt-then-MAC. So
        // the finding is open on Windows, and on Linux this is a guard.
        private static IEnumerable<TestCaseData> WeakSuites()
        {

            var data = new TestCaseData(new[] { CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
                                                  CipherSuite.TLS_RSA_WITH_AES_256_CBC_SHA256,
                                                  CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
                                                  CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256 }).
                           SetName("No session with RSA key transport, and none in CBC mode without encrypt-then-MAC").
                           SetProperty("Finding", "T-27");

            yield return OperatingSystem.IsWindows()
                             ? data.SetCategory(TestCategories.KnownIssue)
                             : data;

        }

        [TestCaseSource(nameof(WeakSuites))]
        [Description("RFC 9325 §4.1: \"Implementations SHOULD NOT negotiate cipher suites based on RSA key transport, a.k.a. \"static RSA\"\" - whoever gets the key of the certificate one day reads every session recorded before, and the passwords in it; §4.2: a cipher suite in CBC mode \"SHOULD NOT be used unless the encrypt_then_mac extension [RFC7366] is also successfully negotiated\"")]
        public async Task No_session_with_RSA_key_transport_or_MAC_then_encrypt(Int32[] Suites)
        {

            var sessions = new List<String>();

            foreach (var suite in Suites)
            {
                if (await Negotiate(suite) is { } session && !(session.EncryptThenMac && NameOf(suite).Contains("_ECDHE_")))
                    sessions.Add(NameOf(suite));
            }

            Assert.That(sessions, Is.Empty);

        }

        #endregion

        #region Guards

        [Test]
        [Property("Finding", "T-27")]
        [Description("RFC 9325 §4.1: \"Implementations MUST NOT negotiate the cipher suites with NULL encryption\", \"SHOULD NOT negotiate cipher suites that use algorithms offering less than 128 bits of security\", \"TLS 1.2 implementations SHOULD NOT negotiate cipher suites based on ephemeral finite-field Diffie-Hellman key agreement\"")]
        public async Task No_session_with([Values(CipherSuite.TLS_RSA_WITH_NULL_SHA256,
                                                  CipherSuite.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
                                                  CipherSuite.TLS_DHE_RSA_WITH_AES_128_GCM_SHA256)] Int32 Suite)
        {
            Assert.That(await Negotiate(Suite), Is.Null, NameOf(Suite));
        }

        [Test]
        [Property("Finding", "T-27")]
        [Description("RFC 9325 §4.2: \"implementation and deployment of the following cipher suites is RECOMMENDED\"")]
        public async Task A_session_with([Values(CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
                                                 CipherSuite.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384)] Int32 Suite)
        {
            Assert.That((await Negotiate(Suite))?.Suite, Is.EqualTo(Suite), NameOf(Suite));
        }

        [Test]
        [Property("Finding", "T-27")]
        [Description("RFC 9325 §4.2.1: \"Servers MUST prefer this cipher suite over weaker cipher suites whenever it is proposed, even if it is not the first proposal\" - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256")]
        public async Task The_recommended_cipher_suite_comes_before_the_weaker_ones()
        {

            var session = await Negotiate(CipherSuite.TLS_RSA_WITH_AES_128_CBC_SHA,
                                          CipherSuite.TLS_RSA_WITH_AES_128_GCM_SHA256,
                                          CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256,
                                          CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256);

            Assert.That(session?.Suite, Is.EqualTo(CipherSuite.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256));

        }

        #endregion

    }

}
