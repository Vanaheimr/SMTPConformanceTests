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

        #region SCRAM-SHA-256 (C-12, C-13, C-28)

        /// <summary>
        /// Send one message through a scripted server that offers SCRAM-SHA-256 only, over
        /// STARTTLS: the result, and whether the client went on to MAIL FROM.
        /// </summary>
        private static async Task<(MailSentStatus Result, Boolean SentMail, String Explanation)> SendWithScram(ScramEnding  Ending,
                                                                                                               String       ServerPassword  = "secret",
                                                                                                               String       ClientPassword  = "secret",
                                                                                                               String?      Prefix          = null,
                                                                                                               String?      Suffix          = null,
                                                                                                               String       IterationCount  = "4096")
        {

            var script = new SmtpServerScript {
                             Certificate     = TestCertificate.CreateServerCertificate(),
                             AuthMechanisms  = [ "SCRAM-SHA-256" ],
                             ScramPassword   = ServerPassword,
                             ScramEnding     = Ending,
                             ScramServerFirstPrefix  = Prefix,
                             ScramServerFirstSuffix  = Suffix,
                             ScramIterationCount     = IterationCount
                         };

            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: "app", Password: ClientPassword);

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            return (result,
                    script.Commands.Any(command => command.Line.StartsWith("MAIL FROM", StringComparison.OrdinalIgnoreCase)),
                    Explain(server));

        }


        [Test(Description = "RFC 5802 §5, RFC 4422 §3: a SCRAM-SHA-256 exchange whose server-final-message comes as a 334, answered with an empty line, then 235 - the client authenticates and sends the message: a guard for the scripted SCRAM server and C-12")]
        [Property("Finding", "C-12")]
        public async Task Scram_with_the_servers_signature_authenticates()
        {

            var (result, sentMail, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge);

            Assert.Multiple(() => {
                Assert.That(result,    Is.EqualTo(MailSentStatus.ok), explanation);
                Assert.That(sentMail,  Is.True,                       explanation);
            });

        }


        [Test(Description = "RFC 5802 §5: \"the client authenticates the server by computing the ServerSignature and comparing it to the value sent by the server. If the two are different, the client MUST consider the authentication exchange to be unsuccessful\" - a wrong v= is no authentication: a guard for C-12")]
        [Property("Finding", "C-12")]
        public async Task Scram_with_a_wrong_server_signature_does_not_authenticate()
        {

            var (_, sentMail, explanation) = await SendWithScram(ScramEnding.WrongServerSignature);

            Assert.That(sentMail, Is.False, "the message is not sent to a server that did not prove it knows the password" + explanation);

        }


        [Test(Description = "RFC 5802 §5: the client authenticates the server by its ServerSignature, which comes in the server-final-message - a 334 in SMTP (RFC 4422 §3, RFC 4954 §4: SMTP has no additional data with success). A 235 without it is a server that never proved it knows the password, and the exchange is not successful")]
        [Property("Finding", "C-12")]
        public async Task Scram_without_the_servers_signature_does_not_authenticate()
        {

            var (_, sentMail, explanation) = await SendWithScram(ScramEnding.SuccessWithoutServerFinal);

            Assert.That(sentMail, Is.False, "the message is not sent to a server that did not prove it knows the password" + explanation);

        }


        [Test(Description = "RFC 5802 §2.2: SaltedPassword := Hi(Normalize(password), salt, i), \"Normalize(str): Apply the SASLprep profile [RFC4013] to the \"str\" string\" - a password typed as \"A\" with a combining diaeresis is the server's \"Äpfelbaum\"")]
        [Property("Finding", "C-13")]
        public async Task Scram_normalizes_the_password_as_SASLprep_has_it()
        {

            var (result, _, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge,
                                                               ServerPassword:  "Äpfelbaum",
                                                               ClientPassword:  "Äpfelbaum");

            Assert.That(result, Is.EqualTo(MailSentStatus.ok), explanation);

        }


        [TestCase("m=ext",          TestName = "A server-first-message with m= does not authenticate: m=ext")]
        [TestCase("m=mandatory-x",  TestName = "A server-first-message with m= does not authenticate: m=mandatory-x")]
        [Description("RFC 5802 §5.1: \"m: This attribute is reserved for future extensibility. In this version of SCRAM, its presence in a client or a server message MUST cause authentication failure when the attribute is parsed by the other end\" - and the server-first-message of §7 is [reserved-mext \",\"] nonce \",\" salt \",\" iteration-count: a server that sends m= is not signed in to, and no message goes to it")]
        [Property("Finding", "C-28")]
        public async Task A_server_first_message_with_m_does_not_authenticate(String Mext)
        {

            var (result, sentMail, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge, Prefix: Mext);

            Assert.Multiple(() => {
                Assert.That(sentMail,  Is.False,                          "a server-first-message with m= MUST cause authentication failure" + explanation);
                Assert.That(result,    Is.Not.EqualTo(MailSentStatus.ok), explanation);
            });

        }


        [Test(Description = "RFC 5802 §5.1: \"Unknown optional extensions MUST be ignored upon receipt\", and §7: server-first-message = ... iteration-count [\",\" extensions] - an x= after i= is no reason to fail: a guard for C-28")]
        [Property("Finding", "C-28")]
        public async Task A_server_first_message_with_an_optional_extension_authenticates()
        {

            var (result, sentMail, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge, Suffix: "x=ignored");

            Assert.Multiple(() => {
                Assert.That(result,    Is.EqualTo(MailSentStatus.ok), explanation);
                Assert.That(sentMail,  Is.True,                       explanation);
            });

        }

        #endregion


        #region More than one optional extension (C-46)

        [TestCase("x=1,x=2",      Category = TestCategories.KnownIssue)]
        [TestCase("x=1,y=2,x=3",  Category = TestCategories.KnownIssue)]
        [TestCase("x=1,y=2")]
        [Description("RFC 5802 §5.1: \"Unknown optional extensions MUST be ignored upon receipt\", and §7: server-first-message = ... iteration-count [\",\" extensions], extensions = attr-val *(\",\" attr-val), \"All extensions are optional\" - nothing says that one comes once only, and the client does not know it")]
        [Property("Finding", "C-46")]
        public async Task Optional_extensions_are_ignored_however_often_they_come(String Extensions)
        {

            var (result, sentMail, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge, Suffix: Extensions);

            Assert.Multiple(() => {
                Assert.That(result,    Is.EqualTo(MailSentStatus.ok), explanation);
                Assert.That(sentMail,  Is.True,                       explanation);
            });

        }

        #endregion


        #region The iteration count of SCRAM-SHA-256 (C-31)

        public static IEnumerable<TestCaseData> IterationCountsOutsideTheGrammar()
        {

            static TestCaseData Case(String IterationCount, String What)
                => new TestCaseData(IterationCount).SetName($"A server-first-message with i={IterationCount} does not authenticate: {What}")
                                                   .SetProperty("Finding", "C-31");

            yield return Case("+4096",  "a plus sign");
            yield return Case(" 4096",  "a space");
            yield return Case("04096",  "a leading zero");
            yield return Case("0",      "zero");
            yield return Case("-1",     "a negative count");

        }

        [TestCaseSource(nameof(IterationCountsOutsideTheGrammar))]
        [Description("RFC 5802 §7: server-first-message = [reserved-mext \",\"] nonce \",\" salt \",\" iteration-count [\",\" extensions], iteration-count = \"i=\" posit-number, posit-number = %x31-39 *DIGIT, \"A positive number\"; RFC 4954 §4: \"A client response consists of a line containing a [BASE64] encoded string. If the client wishes to cancel the authentication exchange, it issues a line with a single \"*\"\" - a server-first-message whose i= is no posit-number is none: the client answers it with no proof computed from it but with \"*\", and no message goes to that server")]
        public async Task A_server_first_message_with_an_iteration_count_outside_the_grammar_does_not_authenticate(String IterationCount)
        {

            var (result, sentMail, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge, IterationCount: IterationCount);

            Assert.Multiple(() => {
                Assert.That(sentMail,  Is.False,                          "i= is no posit-number" + explanation);
                Assert.That(explanation, Does.Contain("C: *<CRLF>"),      "the exchange is cancelled with \"*\", not left to the next command" + explanation);
                Assert.That(result,    Is.Not.EqualTo(MailSentStatus.ok), explanation);
            });

        }


        [TestCase("4096",   TestName = "A server-first-message with i=4096 authenticates (a guard for C-31)")]
        [TestCase("10000",  TestName = "A server-first-message with i=10000 authenticates (a guard for C-31)")]
        [TestCase("4097",   TestName = "A server-first-message with i=4097 authenticates (a guard for C-31)")]
        [Description("RFC 5802 §7: iteration-count = \"i=\" posit-number - the client computes its proof with the count the server names")]
        [Property("Finding", "C-31")]
        public async Task A_server_first_message_with_a_positive_iteration_count_authenticates(String IterationCount)
        {

            var (result, sentMail, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge, IterationCount: IterationCount);

            Assert.Multiple(() => {
                Assert.That(result,    Is.EqualTo(MailSentStatus.ok), explanation);
                Assert.That(sentMail,  Is.True,                       explanation);
            });

        }

        #endregion

        #region An iteration count nobody can wait for (C-41)

        [Test]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "C-41")]
        [Description("RFC 5802 §9: \"A hostile server can perform a computational denial-of-service attack on clients by sending a big iteration count value\" - no requirement, but the client is asked for its limit: 100 million iterations are no reason to compute for a minute, whatever the timeout of the caller")]
        public async Task A_server_first_message_with_a_huge_iteration_count_is_cancelled()
        {

            var sending = Task.Run(() => SendWithScram(ScramEnding.ServerFinalAsChallenge, IterationCount: "100000000"));
            var first   = await Task.WhenAny(sending, Task.Delay(TimeSpan.FromSeconds(10)));

            Assert.That(first, Is.SameAs(sending), "the client still computes after ten seconds");

            var (result, sentMail, explanation) = await sending;

            Assert.Multiple(() => {
                Assert.That(sentMail,     Is.False,                          explanation);
                Assert.That(explanation,  Does.Contain("C: *<CRLF>"),        "the exchange is cancelled with \"*\" (RFC 4954 §4)" + explanation);
                Assert.That(result,       Is.Not.EqualTo(MailSentStatus.ok), explanation);
            });

        }


        [Test(Description = "RFC 7677 §4: \"careful consideration ought to be given to using a significantly higher value\" than 4096 - 600000 iterations, what password guides ask for, are computed: a guard for C-41")]
        [Property("Finding", "C-41")]
        public async Task A_server_first_message_with_600000_iterations_authenticates()
        {

            var (result, sentMail, explanation) = await SendWithScram(ScramEnding.ServerFinalAsChallenge, IterationCount: "600000");

            Assert.Multiple(() => {
                Assert.That(result,    Is.EqualTo(MailSentStatus.ok), explanation);
                Assert.That(sentMail,  Is.True,                       explanation);
            });

        }

        #endregion


        #region The user name (C-39)

        [TestCase("JoaquI\u0301n",  "Joaqu\u00CDn",  "a letter and its accent",  Category = TestCategories.KnownIssue)]
        [TestCase("\u2168",         "IX",            "a compatibility character", Category = TestCategories.KnownIssue)]
        [TestCase("I\u00ADX",       "IX",            "a soft hyphen",            Category = TestCategories.KnownIssue)]
        [TestCase("user",           "user",          "ASCII")]
        [TestCase("b\u00FCro",      "b\u00FCro",     "prepared already")]
        [Description("RFC 5802 §5.1, n: \"Before sending the username to the server, the client SHOULD prepare the username using the \"SASLprep\" profile [RFC4013] of the \"stringprep\" algorithm [RFC3454]\"")]
        [Property("Finding", "C-39")]
        public async Task Scram_prepares_the_user_name(String Typed, String Prepared, String What)
        {

            var script = new SmtpServerScript {
                             Certificate     = TestCertificate.CreateServerCertificate(),
                             AuthMechanisms  = [ "SCRAM-SHA-256" ]
                         };

            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS, Login: Typed, Password: "secret");

            await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var auth  = script.Commands.Select(command => command.Line).First(line => line.StartsWith("AUTH SCRAM-SHA-256 ", StringComparison.Ordinal));
            var first = Encoding.UTF8.GetString(Convert.FromBase64String(auth[19..]));

            Assert.That(first.Split(',')[2], Is.EqualTo("n=" + Prepared), What + Explain(server));

        }

        #endregion

    }

}
