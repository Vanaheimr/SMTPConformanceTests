using System.Diagnostics;
using System.Net.Sockets;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPInterop.LinuxTools.Tests
{

    /// <summary>
    /// Hermod's two clients against aiosmtpd, the SMTP server of the Python world: STARTTLS,
    /// AUTH, SMTPUTF8 and 8-bit content with a server that is neither Postfix nor Hermod's own.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    public sealed class AiosmtpdTests
    {

        #region The server

        private const String Script = """
            import asyncio, ssl, sys
            from aiosmtpd.smtp import SMTP, AuthResult, LoginPassword

            port, folder, auth = int(sys.argv[1]), sys.argv[2], sys.argv[3] == 'auth'

            class Handler:
                async def handle_DATA(self, server, session, envelope):
                    with open(folder + '/mail', 'ab') as out:
                        out.write(('FROM %s %s\n' % (envelope.mail_from, envelope.mail_options)).encode())
                        out.write(('TO %s\n' % envelope.rcpt_tos).encode())
                        out.write(('TLS %s AS %s\n' % (session.ssl is not None, session.auth_data)).encode())
                        out.write(envelope.original_content)
                    return '250 2.0.0 kept'

            def authenticate(server, session, envelope, mechanism, data):
                good = isinstance(data, LoginPassword) and (data.login, data.password) == (b'alice', 'p\u00e4ss word'.encode())
                return AuthResult(success=good, auth_data=mechanism)

            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(folder + '/cert.pem', folder + '/key.pem')

            async def main():
                server = await asyncio.get_running_loop().create_server(
                    lambda: SMTP(Handler(), hostname='mx.aiosmtpd.test', enable_SMTPUTF8=True, tls_context=context,
                                 require_starttls=True, authenticator=authenticate, auth_required=auth), '0.0.0.0', port)
                await server.serve_forever()

            asyncio.run(main())
            """;

        private sealed class Aiosmtpd : IDisposable
        {

            public required Process  Process  { get; init; }
            public required String   Host     { get; init; }
            public required UInt16   Port     { get; init; }
            public required String   Folder   { get; init; }

            public String Mail
                => Wsl.Run($"cat {Folder}/mail", TimeSpan.FromSeconds(15)).StdOut;

            public void Dispose()
            {
                try { Process.Kill(entireProcessTree: true); } catch { }
                Wsl.Run($"pkill -f '^python3 {Folder}/server.py ' ; rm -rf {Folder}", TimeSpan.FromSeconds(15));
            }

        }

        private static async Task<Aiosmtpd> StartAsync(Boolean WithAuth)
        {

            TestEnvironment.RequireWsl("python3", "openssl");

            if (!Wsl.Run("python3 -c 'import aiosmtpd'", TimeSpan.FromSeconds(15)).Success)
                Assert.Ignore("aiosmtpd is not installed (Debian: python3-aiosmtpd) - skipping.");

            var host    = Wsl.VmAddress ?? throw new InconclusiveException("Could not determine the WSL address as seen from the host.");
            var port    = LinuxToolTestBase.RandomListenerPort();
            var folder  = $"/tmp/aiosmtpd-{Guid.NewGuid():N}";
            var script  = Path.Combine(Path.GetTempPath(), $"aiosmtpd-{Guid.NewGuid():N}.py");

            File.WriteAllText(script, Script.ReplaceLineEndings("\n"));

            try
            {

                var prepared = Wsl.Run($"mkdir {folder} && cp '{Wsl.ToWslPath(script)}' {folder}/server.py && " +
                                       $"openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=mx.aiosmtpd.test -keyout {folder}/key.pem -out {folder}/cert.pem 2>&1",
                                       TimeSpan.FromSeconds(30));

                Assert.That(prepared.Success, Is.True, prepared.ToString());

            }
            finally
            {
                File.Delete(script);
            }

            var server    = new Aiosmtpd {
                                Process  = Wsl.StartDetached($"exec python3 {folder}/server.py {port} {folder} {(WithAuth ? "auth" : "open")}", asRoot: false),
                                Host     = host,
                                Port     = port,
                                Folder   = folder
                            };
            var deadline  = DateTime.UtcNow + TimeSpan.FromSeconds(10);

            while (DateTime.UtcNow < deadline && !server.Process.HasExited)
            {
                try
                {
                    using var tcp = new TcpClient();
                    await tcp.ConnectAsync(host, port).WaitAsync(TimeSpan.FromSeconds(1));
                    return server;
                }
                catch
                {
                    await Task.Delay(100);
                }
            }

            var errors = server.Process.HasExited ? server.Process.StandardError.ReadToEnd() : "";
            server.Dispose();
            Assert.Ignore($"aiosmtpd did not become reachable on {host}:{port} - skipping. {errors}");
            throw new InvalidOperationException();

        }

        #endregion

        private static String[] Text(String Marker, String To)
            => [ "From: alice@client.example",
                 $"To: {To}",
                 $"Subject: {Marker}",
                 "Content-Type: text/plain; charset=utf-8",
                 "Content-Transfer-Encoding: 8bit",
                 "",
                 "Grüße",
                 ".leading period",
                 "." ];


        [Test(Description = "RFC 6409, RFC 3207, RFC 4616: the submission client gives aiosmtpd a message over STARTTLS, signed in with a password that is not US-ASCII")]
        public async Task The_submission_client_submits_to_aiosmtpd()
        {

            using var server = await StartAsync(WithAuth: true);
            using var client = new SMTPSubmissionClient(DomainName.Parse(server.Host),
                                                        IPPort.Parse(server.Port),
                                                        Login:                       "alice",
                                                        Password:                    "päss word",
                                                        LocalDomain:                 "client.example",
                                                        UseTLS:                      TLSUsage.STARTTLS,
                                                        RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                                                        ConnectionTimeout:           TimeSpan.FromSeconds(10),
                                                        CommandTimeout:              TimeSpan.FromSeconds(10));

            var marker = $"marker-{Guid.NewGuid():N}";
            var result = await client.Send(new EMailEnvelop(EMail.Parse(Text(marker, "bob@aiosmtpd.test"))), NumberOfRetries: 0);

            Assert.That(result, Is.EqualTo(MailSentStatus.ok), server.Mail);

            Assert.That(server.Mail, Does.Contain("FROM alice@client.example").
                                     And.Contain("TO ['bob@aiosmtpd.test']").
                                     And.Contain("TLS True AS ").
                                     And.Contain(marker).
                                     And.Contain("\r\nGrüße\r\n.leading period\r\n.\r\n"));

        }


        [TestCase("bob@aiosmtpd.test",  "8BITMIME", TestName = "The_relay_gives_aiosmtpd_a_message(8-bit content)")]
        [TestCase("jürgen@aiosmtpd.test", "SMTPUTF8", TestName = "The_relay_gives_aiosmtpd_a_message(UTF-8 recipient)")]
        public async Task The_relay_gives_aiosmtpd_a_message(String To, String Parameter)
        {

            using var server = await StartAsync(WithAuth: false);
            var       log    = new CapturingLogger();

            var marker = $"marker-{Guid.NewGuid():N}";
            var client = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                    LocalHostname     = "relay.hermod.test",
                                                    SmartHost         = server.Host,
                                                    SmartHostPort     = IPPort.Parse(server.Port),
                                                    ConnectTimeoutMs  = 5_000,
                                                    ReadTimeoutMs     = 10_000,
                                                    WriteTimeoutMs    = 10_000
                                                },
                                                null,
                                                new StubDnsClient(),
                                                log);

            var result = (await new MailSender(new CapturingMailQueue(), log, client).
                                    SendDirectAsync(new EMailEnvelop(EMail.Parse(Text(marker, To))), CancellationToken.None)).Single().Result;

            Assert.That(result.Status, Is.EqualTo(SendStatus.Success), log.ToString());

            Assert.That(server.Mail, Does.Contain($"TO ['{To}']").
                                     And.Contain(Parameter).
                                     And.Contain("TLS True").
                                     And.Contain(marker).
                                     And.Contain("\r\nGrüße\r\n.leading period\r\n.\r\n"));

        }

    }

}
