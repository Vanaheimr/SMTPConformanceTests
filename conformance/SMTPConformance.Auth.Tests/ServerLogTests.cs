using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Auth.Tests
{

    /// <summary>
    /// What the server writes into its log of what a client sends. No RFC says anything about a log:
    /// but who reads one line takes it for one event, and a client that is not signed in must not
    /// write lines of its own into it, nor what it signs in with.
    /// </summary>
    [TestFixture]
    public sealed class ServerLogTests
    {

        private const String Forged         = "00:00:00.000 [INF] Authenticated: admin via PLAIN";
        private const String NoRequirement  = "No RFC has a requirement about a log. ";

        private static String Base64(String Text)
            => Convert.ToBase64String(Encoding.UTF8.GetBytes(Text));

        private static X509Certificate2 CertificateOf(String CommonName)
        {

            using var key  = RSA.Create(2048);
            var name       = new X500DistinguishedNameBuilder();
            name.AddCommonName(CommonName);

            using var made = new CertificateRequest(name.Build(), key, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1).
                                 CreateSelfSigned(DateTimeOffset.UtcNow.AddDays(-1), DateTimeOffset.UtcNow.AddDays(1));

            return X509CertificateLoader.LoadPkcs12(made.Export(X509ContentType.Pfx), null);

        }

        /// <summary>
        /// The log of a session of these commands within TLS.
        /// </summary>
        private static async Task<String[]> LogOf(X509Certificate2? Certificate, params String[] Commands)
        {

            await using var server  = await HermodSmtpServerFixture.StartAsync(new() { EnableTls = true });
            var (client, _)         = await server.ConnectSubmissionAsync();

            await using (client)
            {
                await client.EhloAsync();
                await client.StartTlsAsync(ClientCertificate: Certificate);
                await client.EhloAsync();
                foreach (var command in Commands)
                    await client.CommandAsync(command);
                await client.CommandAsync("QUIT");
            }

            return [ .. server.Log.Lines ];

        }

        private static void AssertSingleLines(String[] Log)
        {
            Assert.That(Log,                                                  Is.Not.Empty);
            Assert.That(Log.Where(line => line.Any(Char.IsControl)),          Is.Empty, "entries with a control character in them");
        }


        [TestCase("n,,n=x\r\n" + Forged + ",r=fyko+d2lbbFgONRv9qkxdawL",   Category = TestCategories.KnownIssue, TestName = "A client writes no line of its own into the log: the name of SCRAM")]
        [TestCase("n,,n=x,r=fyko+d2lbbFgONRv9qkxdawL",                                                           TestName = "A client writes no line of its own into the log: SCRAM as it is meant")]
        [Property("Finding", "S-123")]
        [Description(NoRequirement + "The client-first-message of SCRAM is base64, and what is in it is logged as it is: with a line break in it, a client that has no account writes \"Authenticated: admin\" into the log")]
        public async Task A_client_writes_no_line_of_its_own_into_the_log(String ClientFirst)
            => AssertSingleLines(await LogOf(null, "AUTH SCRAM-SHA-256 " + Base64(ClientFirst), "*"));


        [TestCase("x\r\n" + Forged + "\0x\0secret",   Category = TestCategories.KnownIssue, TestName = "The names of PLAIN write no line into the log: a line break in the authzid")]
        [TestCase("\0x\r\n" + Forged + "\0secret",                                          TestName = "The names of PLAIN write no line into the log: a line break in the authcid")]
        [TestCase("y\0x\0secret",                                                          TestName = "The names of PLAIN write no line into the log: two names")]
        [Property("Finding", "S-123")]
        [Description(NoRequirement + "\"'x' asked to act as '...' - refused\" is a warning, logged before the password is looked at: whoever asks needs no account. The authcid is a guard: a name that SASLprep refuses is not in the log")]
        public async Task The_names_of_PLAIN_write_no_line_into_the_log(String Message)
            => AssertSingleLines(await LogOf(null, "AUTH PLAIN " + Base64(Message)));


        [TestCase("NOOP \u001B[2J\u001B[1;1H" + Forged,   Category = TestCategories.KnownIssue, TestName = "A command writes no control sequence into the log: ESC")]
        [TestCase("NOOP " + Forged,                                                             TestName = "A command writes no control sequence into the log: printable text")]
        [Property("Finding", "S-123")]
        [Description(NoRequirement + "An ESC in a command begins a control sequence of the terminal the log is shown in: here one that clears the screen")]
        public async Task A_command_writes_no_control_sequence_into_the_log(String Command)
            => AssertSingleLines(await LogOf(null, Command));


        [TestCase("x\n" + Forged,   Category = TestCategories.KnownIssue, TestName = "The name in a certificate writes no line into the log: a line break")]
        [TestCase("x",                                                    TestName = "The name in a certificate writes no line into the log: a name")]
        [Property("Finding", "S-123")]
        [Description(NoRequirement + "A client may present a certificate it made itself: its subject is whatever it likes")]
        public async Task The_name_in_a_certificate_writes_no_line_into_the_log(String CommonName)
        {
            using var certificate = CertificateOf(CommonName);
            var log = await LogOf(certificate);
            Assert.That(log, Has.Some.Contains("Client certificate:"), "the certificate arrived");
            AssertSingleLines(log);
        }


        [Test(Description = "RFC 5802 §9: whoever sees an exchange of SCRAM \"can gain sufficient information to mount an offline dictionary or brute-force attack that can be used to recover the user's password\" - it says so of an exchange without TLS, and asks for TLS. The log of this server has the exchange, all of it, though it leaves out the lines it came in as \"(credentials)\"")]
        [Property("Finding", "S-124")]
        [Category(TestCategories.KnownIssue)]
        public async Task The_log_has_no_exchange_of_SCRAM_in_it()
        {

            await using var server  = await HermodSmtpServerFixture.StartAsync(new() { EnableTls = true });
            var (client, _)         = await server.ConnectSubmissionAsync();
            String proof;

            await using (client)
            {
                await client.EhloAsync();
                await client.StartTlsAsync();
                await client.EhloAsync();
                var first  = await client.CommandAsync("AUTH SCRAM-SHA-256 " + Base64("n,,n=nobody,r=fyko+d2lbbFgONRv9qkxdawL"));
                Assert.That(first.Code, Is.EqualTo(334), first.ToString());
                var nonce  = Encoding.UTF8.GetString(Convert.FromBase64String(first.Lines[0])).Split(',')[0][2..];
                proof      = Convert.ToBase64String(SHA256.HashData("a proof"u8));
                var last   = await client.CommandAsync(Base64($"c=biws,r={nonce},p={proof}"));
                Assert.That(last.Code, Is.EqualTo(535), last.ToString());
            }

            Assert.That(server.Log.Lines.Where(line => line.Contains(proof)), Is.Empty);

        }

    }

}
