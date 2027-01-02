using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class SubmissionClientTests
    {

        private static List<String> Commands(SmtpServerScript Script)
        {
            lock (Script.Commands)
                return [ .. Script.Commands.Select(command => command.Line) ];
        }


        #region C-17: no initial response beyond the line length

        [Test(Description = "RFC 4954 §4: \"If use of the initial response argument would cause the AUTH command to exceed this length, the client MUST NOT use the initial response parameter (and instead proceed as defined in Section 5.1 of [SASL])\" - RFC 5321 §4.5.3.1.4: 512 octets with CR LF; a password of 400 octets goes after the 334")]
        [Property("Finding", "C-17")]
        public async Task A_long_password_goes_without_an_initial_response()
        {

            var password = new String('p', 400);

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), AuthMechanisms = [ "PLAIN" ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: "app", Password: password);

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var lines  = Commands(script);
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assume.That(auth, Is.Not.Negative, "the client signed in" + Explain(server));

            Assert.Multiple(() => {
                Assert.That(Encoding.UTF8.GetByteCount(lines[auth]) + 2, Is.LessThanOrEqualTo(512), "the AUTH command fits a command line - the response after the 334 need not (RFC 4954 §4)" + Explain(server));
                Assert.That(lines[auth],  Is.EqualTo("AUTH PLAIN").IgnoreCase, Explain(server));
                Assert.That(Encoding.UTF8.GetString(Convert.FromBase64String(lines.ElementAtOrDefault(auth + 1) ?? "")),
                            Is.EqualTo("\0app\0" + password), Explain(server));
                Assert.That(result,       Is.EqualTo(MailSentStatus.ok), Explain(server));
            });

        }

        #endregion


        #region C-18: a challenge that is no base64 is cancelled

        public static IEnumerable<TestCaseData> ChallengesThatAreNoBase64()
        {

            TestCaseData Case(String Name, String Challenge)
                => new TestCaseData(Challenge).SetName($"A SCRAM challenge that is no base64: {Name}")
                                              .SetProperty("Finding", "C-18");

            var serverFirst = Convert.ToBase64String(Encoding.UTF8.GetBytes("r=abc,s=c2FsdA==,i=4096"));

            yield return Case("not the alphabet",     "334 %%% not base64 %%%");
            yield return Case("a space inside it",    "334 " + serverFirst.Insert(8, " "));

        }


        [TestCaseSource(nameof(ChallengesThatAreNoBase64))]
        [Description("RFC 4954 §4: \"If the client cannot BASE64 decode any of the server's challenges, it MUST cancel the authentication using the \"*\" response. In particular, servers and clients MUST reject (and not ignore) any character not explicitly allowed by the BASE64 alphabet\" - the answer to such a challenge is \"*\", and no message goes")]
        public async Task A_challenge_that_is_no_base64_is_cancelled(String Challenge)
        {

            var script = new SmtpServerScript {
                             Certificate          = TestCertificate.CreateServerCertificate(),
                             AuthMechanisms       = [ "SCRAM-SHA-256" ],
                             ScramFirstChallenge  = Challenge
                         };

            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: "app", Password: "secret");

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var lines  = Commands(script);
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assume.That(auth, Is.Not.Negative, "the client began to sign in" + Explain(server));

            Assert.Multiple(() => {
                // The scripted server records the initial response once more, on its own line.
                Assert.That(lines.Skip(auth + 1).SkipWhile(line => line == lines[auth].Split(' ').Last()).FirstOrDefault(),
                            Is.EqualTo("*"), "the answer to the challenge" + Explain(server));
                Assert.That(lines, Has.None.StartsWith("MAIL FROM"),                                     Explain(server));
                Assert.That(result, Is.Not.EqualTo(MailSentStatus.ok),                                   Explain(server));
            });

        }

        #endregion


        #region CRAM-MD5

        [TestCase("tanstaaftanstaaf",  "tim b913a602c7eda7a495b4e6e7334d3890",  TestName = "CRAM-MD5 answers the challenge of RFC 2195 as RFC 2195 does")]
        [TestCase(null,                "tim 97087cb2afc84b5c6e2627f2d27f9d5e",  TestName = "CRAM-MD5 takes the MD5 digest of a password of more than 64 octets")]
        [Description("RFC 2195 §2: the response is \"a string consisting of the user name, a space, and a 'digest'\", the keyed MD5 of the challenge, \"sent in hexadecimal format, using lower-case ASCII characters\"; \"If the shared secret is longer than 64 bytes, the MD5 digest of the shared secret is used as a 16 byte input to the keyed MD5 calculation\" - against a server that offers CRAM-MD5 alone")]
        public async Task CRAM_MD5_answers_the_challenge(String? Password, String Expected)
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), AuthMechanisms = [ "CRAM-MD5" ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: "tim", Password: Password ?? new String('p', 80));

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var lines  = Commands(script);
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assert.That(auth, Is.Not.Negative, "the client began to sign in" + Explain(server));

            Assert.Multiple(() => {
                Assert.That(Encoding.UTF8.GetString(Convert.FromBase64String(lines.ElementAtOrDefault(auth + 1) ?? "")), Is.EqualTo(Expected), Explain(server));
                Assert.That(result, Is.EqualTo(MailSentStatus.ok), Explain(server));
            });

        }

        #endregion


        #region C-42: a temporary authentication failure

        private const String NotThePassword = "RFC 4954 §6, 454 4.7.0: \"This response to the AUTH command indicates that the authentication failed due to a temporary server failure. The client SHOULD NOT prompt the user for another password in this case, and should instead notify the user of server failure\" - which takes a client that says what it was: InvalidLogin, with no reply in the result, is what a wrong password gives";

        [TestCase("454 4.7.0 Temporary authentication failure",  false, TestName = "A temporary authentication failure is no wrong password", Description = NotThePassword, Category = TestCategories.KnownIssue)]
        [TestCase("535 5.7.8 Authentication credentials invalid", true, TestName = "Invalid credentials are an invalid login",                Description = "RFC 4954 §6, 535 5.7.8: \"the authentication failed due to invalid or insufficient authentication credentials\" (a guard)")]
        [Property("Finding", "C-42")]
        public async Task An_authentication_that_fails_says_why(String Reply, Boolean Invalid)
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), AuthMechanisms = [ "PLAIN" ], AuthReply = Reply };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: "app", Password: "secret");

            var result = await client.SendWithResult(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.Multiple(() => {
                Assert.That(Commands(script), Has.Some.StartsWith("AUTH PLAIN"), Explain(server));
                Assert.That(Commands(script), Has.None.StartsWith("MAIL FROM"),  Explain(server));
                if (Invalid)
                    Assert.That(result.Status, Is.EqualTo(MailSentStatus.InvalidLogin), result.ToString());
                else
                    Assert.That(result.Status != MailSentStatus.InvalidLogin || (Int32?) result.StatusCode == 454, Is.True,
                                $"The result is \"{result}\" - the one of a wrong password" + Explain(server));
            });

        }

        #endregion


        #region C-45: the user name of PLAIN and LOGIN

        [TestCase("PLAIN",  "JoaquI\u0301n",  "Joaqu\u00CDn",  Category = TestCategories.KnownIssue)]
        [TestCase("LOGIN",  "JoaquI\u0301n",  "Joaqu\u00CDn",  Category = TestCategories.KnownIssue)]
        [TestCase("PLAIN",  "b\u00FCro",      "b\u00FCro")]
        [TestCase("LOGIN",  "user",           "user")]
        [Description("RFC 4954 §4: \"The authorization identity generated by this [SASL] exchange is a \"simple username\" (in the sense defined in [SASLprep]), and both client and server SHOULD (*) use the [SASLprep] profile of the [StringPrep] algorithm to prepare these names for transmission or comparison\" - with PLAIN and LOGIN it is the name the client signs in with")]
        [Property("Finding", "C-45")]
        public async Task PLAIN_and_LOGIN_prepare_the_user_name(String Mechanism, String Typed, String Prepared)
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), AuthMechanisms = [ Mechanism ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: Typed, Password: "secret");

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.Multiple(() => {
                Assert.That(SaslNames.Of(Commands(script)),  Is.EqualTo(Prepared),          Explain(server));
                Assert.That(result,                          Is.EqualTo(MailSentStatus.ok), Explain(server));
            });

        }

        #endregion


        #region C-44: another mechanism

        [TestCase("SCRAM-SHA-256",  "PLAIN",  "432 4.7.12 A password transition is needed",        Category = TestCategories.KnownIssue, Description = "RFC 4954 §6, 432 4.7.12: \"This response to the AUTH command indicates that the user needs to transition to the selected authentication mechanism. This is typically done by authenticating once using the [PLAIN] authentication mechanism\" - over TLS, with PLAIN offered")]
        [TestCase("PLAIN",          "LOGIN",  "534 5.7.9 Authentication mechanism is too weak",    Category = TestCategories.KnownIssue, Description = "RFC 4954 §6, 534 5.7.9: \"This response to the AUTH command indicates that the selected authentication mechanism is weaker than server policy permits for that user. The client SHOULD retry with a new authentication mechanism\"")]
        [TestCase("SCRAM-SHA-256",  "PLAIN",  "534 5.7.9 Authentication mechanism is too weak",    Category = TestCategories.KnownIssue, Description = "RFC 4954 §6, 534 5.7.9: \"This response to the AUTH command indicates that the selected authentication mechanism is weaker than server policy permits for that user. The client SHOULD retry with a new authentication mechanism\"")]
        [TestCase("",               "PLAIN",  "",                                                 Description = "RFC 4954 §4: a mechanism the server takes (a guard)")]
        [Property("Finding", "C-44")]
        public async Task A_mechanism_the_server_refuses_is_followed_by_another(String Refused, String Taken, String Reply)
        {

            var script = new SmtpServerScript {
                             Certificate     = TestCertificate.CreateServerCertificate(),
                             AuthMechanisms  = Refused.Length > 0 ? [ Refused, Taken ] : [ Taken ],
                             AuthRefusals    = new Dictionary<String, String> { [Refused] = Reply }
                         };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: "app", Password: "secret");

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.Multiple(() => {
                Assert.That(Commands(script).Where(line => line.StartsWith("AUTH ", StringComparison.Ordinal)).Select(line => line.Split(' ')[1]),
                            Is.EqualTo(Refused.Length > 0 ? new[] { Refused, Taken } : [ Taken ]), Explain(server));
                Assert.That(result, Is.EqualTo(MailSentStatus.ok), Explain(server));
            });

        }

        #endregion

    }

}
