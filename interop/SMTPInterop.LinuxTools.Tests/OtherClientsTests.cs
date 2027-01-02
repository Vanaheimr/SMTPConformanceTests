using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPInterop.LinuxTools.Tests
{

    /// <summary>
    /// Four programs that submit mail with an SMTP client of their own, and share no code with
    /// one another: curl, msmtp (GnuTLS and GNU SASL), s-nail (OpenSSL) and NeoMutt.
    /// </summary>
    [TestFixture]
    [Category(TestCategories.Wsl)]
    public sealed class OtherClientsTests : LinuxToolTestBase
    {

        private const String Password = "correct horse battery staple";

        /// <summary>
        /// A message on the standard input of a command.
        /// </summary>
        private static String Mail(String Marker, String Body = "hello\\n.leading period\\n..two\\n.")
            => $"printf 'From: alice@hermod.test\\nTo: alice@hermod.test\\nSubject: {Marker}\\n\\n{Body}\\n'";

        private async Task Arrived(String Marker, Wsl.Result Result)
        {

            Assert.That(Result.Success, Is.True, Result + "\nThe server:\n" + String.Join("\n", Server.Log.Lines));

            var mail = await Server.Storage.WaitForMarkerAsync(Marker);

            Assert.That(mail, Is.Not.Null, Result.ToString());
            Assert.That(mail!.Raw.ReplaceLineEndings("\n").TrimEnd('\n'), Does.EndWith("\n\nhello\n.leading period\n..two\n."));

        }


        #region curl

        [TestCase("PLAIN",          TestName = "curl_submits_with_AUTH(PLAIN)")]
        [TestCase("LOGIN",          TestName = "curl_submits_with_AUTH(LOGIN)")]
        public async Task Curl_submits(String Mechanism)
        {

            Require("curl");

            var marker = Marker();
            var result = Wsl.Run($"{Mail(marker)} | curl -sS -v --max-time 30 --ssl-reqd --insecure --crlf --login-options 'AUTH={Mechanism}' " +
                                 $"--user 'alice:{Password}' --mail-from alice@hermod.test --mail-rcpt alice@hermod.test --upload-file - " +
                                 $"smtp://{LinuxSideHost}:{Server.SubmissionPort}/client.example 2>&1",
                                 TimeSpan.FromSeconds(45));

            await Arrived(marker, result);

        }


        [Test(Description = "RFC 8314 §3.3: curl submits over implicit TLS, with the mechanism it chooses itself")]
        public async Task Curl_submits_over_implicit_tls()
        {

            Require("curl");

            var marker = Marker();
            var result = Wsl.Run($"{Mail(marker)} | curl -sS -v --max-time 30 --insecure --crlf " +
                                 $"--user 'alice:{Password}' --mail-from alice@hermod.test --mail-rcpt alice@hermod.test --upload-file - " +
                                 $"smtps://{LinuxSideHost}:{Server.ImplicitTlsPort}/client.example 2>&1",
                                 TimeSpan.FromSeconds(45));

            await Arrived(marker, result);

        }

        #endregion

        #region msmtp

        [TestCase("plain")]
        [TestCase("login")]
        // Without TLS: over it, msmtp 1.8.28 with GNU SASL 2.2.2 gives SCRAM-SHA-256 up before it sends AUTH.
        [TestCase("scram-sha-256", "off")]
        public async Task Msmtp_submits(String Mechanism, String Tls = "on")
        {

            Require("msmtp");

            var marker = Marker();
            var result = Wsl.Run($"{Mail(marker)} | msmtp --debug --host={LinuxSideHost} --port={Server.SubmissionPort} --domain=client.example --timeout=20 " +
                                 $"--tls={Tls} --tls-starttls={Tls} --tls-certcheck=off --auth={Mechanism} --user=alice --passwordeval=\"echo '{Password}'\" " +
                                 "--from=alice@hermod.test alice@hermod.test 2>&1",
                                 TimeSpan.FromSeconds(45));

            await Arrived(marker, result);

        }

        #endregion

        #region s-nail

        [TestCase("plain")]
        [TestCase("login")]
        public async Task Snail_submits(String Mechanism)
        {

            Require("s-nail");

            var marker = Marker();
            var user   = $"alice:{Uri.EscapeDataString(Password)}";
            var result = Wsl.Run($"printf 'hello\\n.leading period\\n..two\\n.\\n' | s-nail -:/ -v -s '{marker}' -r alice@hermod.test -S v15-compat -S tls-verify=ignore " +
                                 $"-S hostname=client.example -S smtp-hostname=client.example -S smtp-auth={Mechanism} -S smtp-use-starttls " +
                                 $"-S 'mta=smtp://{user}@{LinuxSideHost}:{Server.SubmissionPort}' alice@hermod.test 2>&1",
                                 TimeSpan.FromSeconds(45));

            await Arrived(marker, result);

        }

        #endregion

        #region NeoMutt

        [TestCase("plain")]
        [TestCase("login")]
        public async Task NeoMutt_submits(String Mechanism)
        {

            Require("neomutt");

            var marker = Marker();
            var trusted = Path.Combine(Path.GetTempPath(), $"smtp-interop-{Guid.NewGuid():N}.pem");
            File.WriteAllText(trusted, Server.Certificate!.ExportCertificatePem());

            try
            {

            var result = Wsl.Run($"printf 'hello\\n.leading period\\n..two\\n.\\n' | neomutt -n -F /dev/null -d 2 -l /dev/stdout -e 'set from=alice@hermod.test; set hostname=client.example; " +
                                 $"set ssl_starttls=yes; set ssl_force_tls=yes; set ssl_verify_host=no; set ssl_verify_dates=no; set certificate_file=\"{Wsl.ToWslPath(trusted)}\"; set record=\"\"; " +
                                 $"set smtp_authenticators=\"{Mechanism}\"; set smtp_pass=\"{Password}\"; set smtp_url=\"smtp://alice@{LinuxSideHost}:{Server.SubmissionPort}\"' " +
                                 $"-s '{marker}' -- alice@hermod.test 2>&1",
                                 TimeSpan.FromSeconds(45));

            await Arrived(marker, result);

            }
            finally { File.Delete(trusted); }

        }

        #endregion

    }

}
