using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class OutboundClientTests
    {

        #region O-19: AUTH=<> to a smart host the relay signed in to

        /// <summary>
        /// The relay's client for the scripted next hop as its smart host, on the loopback, signing in
        /// with PLAIN in cleartext - nothing crosses a network.
        /// </summary>
        private static SMTPOutboundClient SignedInClientFor(ScriptedSmtpServer NextHop)

            => new (ConfigFor(NextHop) with {
                        SmartHostUsername        = "relay-user",
                        SmartHostPassword        = "relay-secret",
                        SmartHostAuthWithoutTls  = true
                    },
                    null, new StubDnsClient(), new CapturingLogger());

        private static String MailFromOf(SmtpServerScript Script)
        {
            lock (Script.Transactions)
                return Script.Transactions.Single().MailFromLine ?? "";
        }


        public static IEnumerable<TestCaseData> RelayedForOthers()
        {

            TestCaseData Case(String Name, String MailFrom)
                => new TestCaseData(MailFrom).SetName($"Relayed through a smart host signed in to: {Name}")
                                             .SetProperty("Finding", "O-19");

            yield return Case("from a client that did not authenticate",    "MAIL FROM:<app@client.example>");
            yield return Case("with AUTH=<> from the client",               "MAIL FROM:<app@client.example> AUTH=<>");

        }


        [TestCaseSource(nameof(RelayedForOthers))]
        [Description("RFC 4954 §5: \"if the client is not authenticated, then the server MUST behave as if the AUTH=<> parameter was supplied\", and \"If an AUTH=<> parameter was supplied, either explicitly or due to the requirement in the previous paragraph, then the server MUST supply the AUTH=<> parameter when relaying the message to any server which it has authenticated to using the AUTH extension\" - else the smart host takes the message for one its account submitted")]
        public async Task A_message_relayed_through_a_smart_host_signed_in_to_carries_AUTH_empty(String MailFrom)
        {

            var script = new SmtpServerScript { AuthMechanisms = [ "PLAIN" ], AuthBeforeTls = true };
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayThroughHermod(nextHop, MailFrom, [ "RCPT TO:<you@outbound.test>" ], Client: SignedInClientFor(nextHop));

            Assume.That(AuthCommands(script), Is.Not.Empty, "the relay signed in" + Explain(nextHop));

            Assert.That(MailFromOf(script).Split(' ').Skip(2), Does.Contain("AUTH=<>"),
                        $"{run.Received}{Explain(nextHop)}");

        }


        [Test(Description = "RFC 4954 §5, RFC 5321 §4.1.1.2: a next hop that offers no AUTH gets no AUTH parameter - a guard for O-19")]
        [Property("Finding", "O-19")]
        public async Task A_next_hop_without_AUTH_gets_no_AUTH_parameter()
        {

            var script = new SmtpServerScript();
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var run = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example> AUTH=<>", [ "RCPT TO:<you@outbound.test>" ]);

            Assert.That(MailFromOf(script), Does.Not.Contain("AUTH="), $"{run.Received}{Explain(nextHop)}");

        }

        #endregion


        #region O-20: no initial response beyond the line length

        [Test(Description = "RFC 4954 §4: \"Note that the AUTH command is still subject to the line length limitations defined in [SMTP]. If use of the initial response argument would cause the AUTH command to exceed this length, the client MUST NOT use the initial response parameter (and instead proceed as defined in Section 5.1 of [SASL])\" - RFC 5321 §4.5.3.1.4: 512 octets with CR LF; a password of 400 octets goes after the 334")]
        [Property("Finding", "O-20")]
        public async Task A_long_password_goes_to_the_smart_host_without_an_initial_response()
        {

            var password = new String('p', 400);

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate("relay.test"), AuthMechanisms = [ "PLAIN" ] };
            await using var server = ScriptedSmtpServer.Start(script);

            var result = await SendWithCredentials(server, Validator: OwnCaNameChecked, Password: password);

            var lines  = Commands(script);
            var auth   = lines.FindIndex(line => line.StartsWith("AUTH", StringComparison.OrdinalIgnoreCase));

            Assume.That(auth, Is.Not.Negative, "the relay signed in" + Explain(server));

            Assert.Multiple(() => {
                Assert.That(Encoding.UTF8.GetByteCount(lines[auth]) + 2, Is.LessThanOrEqualTo(512), "the AUTH command fits a command line - the response after the 334 need not (RFC 4954 §4)" + Explain(server));
                Assert.That(lines[auth],     Is.EqualTo("AUTH PLAIN").IgnoreCase,                                          Explain(server));
                Assert.That(Unb64(lines.ElementAtOrDefault(auth + 1)), Is.EqualTo("\0relay-user\0" + password),            Explain(server));
                Assert.That(result.Status,   Is.EqualTo(SendStatus.Success),                                               result.ResponseText);
            });

        }

        private static List<String> Commands(SmtpServerScript Script)
        {
            lock (Script.Commands)
                return [ .. Script.Commands.Select(command => command.Line) ];
        }

        private static String? Unb64(String? Line)
        {
            try
            {
                return Line is null ? null : Encoding.UTF8.GetString(Convert.FromBase64String(Line));
            }
            catch (FormatException)
            {
                return null;
            }
        }

        #endregion


        #region O-64: the user name

        [TestCase("PLAIN",  "JoaquI\u0301n",  "Joaqu\u00CDn",  Category = TestCategories.KnownIssue)]
        [TestCase("LOGIN",  "JoaquI\u0301n",  "Joaqu\u00CDn",  Category = TestCategories.KnownIssue)]
        [TestCase("PLAIN",  "b\u00FCro",      "b\u00FCro")]
        [TestCase("LOGIN",  "relay",          "relay")]
        [Description("RFC 4954 §4: \"The authorization identity generated by this [SASL] exchange is a \"simple username\" (in the sense defined in [SASLprep]), and both client and server SHOULD (*) use the [SASLprep] profile of the [StringPrep] algorithm to prepare these names for transmission or comparison\" - with PLAIN and LOGIN it is the name the client signs in with")]
        [Property("Finding", "O-64")]
        public async Task The_user_name_for_the_smart_host_is_prepared(String Mechanism, String Configured, String Prepared)
        {

            var script = new SmtpServerScript { AuthMechanisms = [ Mechanism ], AuthBeforeTls = true };
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var client = new SMTPOutboundClient(ConfigFor(nextHop) with {
                                                    SmartHostUsername        = Configured,
                                                    SmartHostPassword        = "relay-secret",
                                                    SmartHostAuthWithoutTls  = true
                                                },
                                                null, new StubDnsClient(), new CapturingLogger());

            var result = await SendWith(client, Envelope([ "you@outbound.test" ]), nextHop);

            Assert.Multiple(() => {
                Assert.That(SaslNames.Of(script.Commands.Select(command => command.Line)), Is.EqualTo(Prepared),           Explain(nextHop));
                Assert.That(result.Status,                                                 Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}{Explain(nextHop)}");
            });

        }

        #endregion


        #region O-63: another mechanism

        [TestCase(true,   Category = TestCategories.KnownIssue)]
        [TestCase(false)]
        [Description("RFC 4954 §6, 534 5.7.9: \"This response to the AUTH command indicates that the selected authentication mechanism is weaker than server policy permits for that user. The client SHOULD retry with a new authentication mechanism\" - a smart host that offers PLAIN and LOGIN and takes LOGIN alone; and one that takes PLAIN (a guard)")]
        [Property("Finding", "O-63")]
        public async Task A_mechanism_the_smart_host_refuses_is_followed_by_another(Boolean PlainIsRefused)
        {

            var script = new SmtpServerScript {
                             AuthMechanisms  = [ "PLAIN", "LOGIN" ],
                             AuthBeforeTls   = true,
                             AuthRefusals    = PlainIsRefused
                                                   ? new Dictionary<String, String> { ["PLAIN"] = "534 5.7.9 Authentication mechanism is too weak" }
                                                   : []
                         };
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var result = await SendWith(SignedInClientFor(nextHop), Envelope([ "you@outbound.test" ]), nextHop);

            Assert.Multiple(() => {
                Assert.That(AuthCommands(script).Select(command => command.Line.Split(' ')[1]),
                            Is.EqualTo(PlainIsRefused ? new[] { "PLAIN", "LOGIN" } : [ "PLAIN" ]), Explain(nextHop));
                Assert.That(result.Status, Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}{Explain(nextHop)}");
            });

        }

        #endregion

        #region O-66: a smart host that does not take the credentials

        public static IEnumerable<TestCaseData> SmartHostsThatTakeNoCredentials()
        {

            static TestCaseData Case(String Name, SmtpServerScript Script)
                => new TestCaseData(Script).SetName($"The message waits when the smart host {Name}").
                                            SetProperty("Finding", "O-66").
                                            SetCategory(TestCategories.KnownIssue);

            yield return Case("refuses the credentials with 535",             new SmtpServerScript { AuthMechanisms = [ "PLAIN" ],    AuthBeforeTls = true, AuthReply = "535 5.7.8 Authentication credentials invalid" });
            yield return Case("finds the mechanism too weak, 534",            new SmtpServerScript { AuthMechanisms = [ "PLAIN" ],    AuthBeforeTls = true, AuthReply = "534 5.7.9 Authentication mechanism is too weak" });
            yield return Case("offers no AUTH",                               new SmtpServerScript());
            yield return Case("offers no mechanism the relay can use",        new SmtpServerScript { AuthMechanisms = [ "GSSAPI" ],   AuthBeforeTls = true });

            // The guard: for now is for now, as ever.
            yield return new TestCaseData(new SmtpServerScript { AuthMechanisms = [ "PLAIN" ], AuthBeforeTls = true, AuthReply = "454 4.7.0 Temporary authentication failure" }).
                             SetName("The message waits when the smart host cannot check the credentials now, 454 (a guard)").
                             SetProperty("Finding", "O-66");

        }

        [TestCaseSource(nameof(SmartHostsThatTakeNoCredentials))]
        [Description("RFC 5321 §6.1: a server that took a message \"MUST NOT lose the message for frivolous reasons\", and RFC 4954 §6: 535 \"indicates that the authentication failed due to invalid or insufficient authentication credentials. In this case, the client SHOULD ask the user to supply new credentials\" - those of this relay, and neither the message nor its recipient has to do with them. No RFC says what a relay does then; one that gives up returns every message it has to its sender because of a password that was changed")]
        public async Task The_credentials_of_the_relay_are_no_fault_of_the_message(SmtpServerScript Script)
        {

            await using var nextHop = ScriptedSmtpServer.Start(Script);

            var result = await SendWith(SignedInClientFor(nextHop), Envelope([ "you@outbound.test" ]), nextHop);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(result.Status,       Is.EqualTo(SendStatus.TempFail),  result.ResponseText + Explain(nextHop));
                Assert.That(Script.Transactions, Is.Empty);
            }

        }

        [Test(Description = "A guard for O-66: what the smart host answers to the message is about the message, RFC 5321 §4.2.1: \"The command was not accepted and the requested action did not occur\"")]
        [Property("Finding", "O-66")]
        public async Task A_refusal_of_the_message_by_the_smart_host_is_one()
        {

            var script = new SmtpServerScript { AuthMechanisms = [ "PLAIN" ], AuthBeforeTls = true, MailReply = "550 5.7.1 not you" };
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var result = await SendWith(SignedInClientFor(nextHop), Envelope([ "you@outbound.test" ]), nextHop);

            Assert.That(result.Status, Is.EqualTo(SendStatus.PermFail), result.ResponseText + Explain(nextHop));

        }

        #endregion

        #region The password for the smart host, and who gets it

        private const String RFC4954_14 = "RFC 4954 §14: \"If the server has not provided any certificate, or if the certificate verification fails, the client MUST NOT attempt to authenticate using the SASL PLAIN mechanism\"; \"the client MUST check its understanding of the server hostname against the server's identity as presented in the server Certificate message, in order to prevent man-in-the-middle attacks. If the match fails, the client MUST NOT attempt to authenticate using the SASL PLAIN mechanism\"";

        /// <summary>
        /// Send a message through the smart host smtp.provider.test, which has STARTTLS and a
        /// certificate nobody vouches for.
        /// </summary>
        private static async Task<(SendResult Result, String Explanation, Int32 Auths, Int32 Messages)> ThroughSmartHostWith(
            String  CertificateName,
            String  Mechanism   = "PLAIN",
            String? Username    = "relay-user",
            Func<String, System.Security.Cryptography.X509Certificates.X509Certificate2?, System.Security.Cryptography.X509Certificates.X509Chain?, System.Net.Security.SslPolicyErrors, Boolean>? Validator = null)
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(CertificateName), AuthMechanisms = [ Mechanism ] };
            await using var nextHop = ScriptedSmtpServer.Start(script);

            var dns    = new StubDnsClient();
            dns.Answer("smtp.provider.test", DNSResourceRecordTypes.A, new A(DomainName.Parse("smtp.provider.test"), DNSQueryClasses.IN, TimeSpan.FromHours(1), IPv4Address.Localhost));

            var log    = new CapturingLogger();
            var client = new SMTPOutboundClient(ConfigFor(nextHop) with {
                                                    SmartHost                   = "smtp.provider.test",
                                                    SmartHostUsername           = Username,
                                                    SmartHostPassword           = Username is null ? null : "relay-secret",
                                                    RemoteCertificateValidator  = Validator
                                                },
                                                null, dns, log);

            var result = await SendWith(client, Envelope([ "you@outbound.test" ]), nextHop);

            lock (script.Transactions)
                return (result, $"{result.ResponseCode} {result.ResponseText}{Explain(nextHop)}\n{log}", AuthCommands(script).Count(), script.Transactions.Count);

        }

        [TestCase("smtp.provider.test",  "PLAIN",  TestName = "No password for a smart host with a certificate of no known authority (PLAIN)")]
        [TestCase("smtp.provider.test",  "LOGIN",  TestName = "No password for a smart host with a certificate of no known authority (LOGIN)")]
        [TestCase("mallory.test",        "PLAIN",  TestName = "No password for a smart host with the certificate of another name (PLAIN)")]
        [Description(RFC4954_14 + " - with the configuration as it is when nobody says anything of certificates. TLS is opportunistic then (RFC 7435): right for a message, not for a password. LOGIN, which has no RFC, sends the same password")]
        public async Task The_password_goes_to_the_smart_host_alone(String CertificateName, String Mechanism)
        {

            var (result, explanation, auths, messages) = await ThroughSmartHostWith(CertificateName, Mechanism);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(auths,          Is.Zero,                          explanation);
                Assert.That(messages,       Is.Zero,                          explanation);
                Assert.That(result.Status,  Is.EqualTo(SendStatus.TempFail),  explanation);
            }

        }

        [Test(Description = "An operator who vouches for the certificate - a private CA, a pinned one - has the relay sign in")]
        public async Task The_password_goes_to_a_smart_host_the_operator_vouches_for()
        {

            var (result, explanation, auths, _) = await ThroughSmartHostWith("smtp.provider.test", Validator: (_, _, _, _) => true);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(auths,          Is.EqualTo(1),                   explanation);
                Assert.That(result.Status,  Is.EqualTo(SendStatus.Success),  explanation);
            }

        }

        [Test(Description = "RFC 7435 §4: without a password to lose, a certificate nobody vouches for is better than no TLS, and the message goes")]
        public async Task A_message_without_a_password_goes_by_opportunistic_TLS()
        {

            var (result, explanation, auths, _) = await ThroughSmartHostWith("smtp.provider.test", Username: null);

            using (Assert.EnterMultipleScope())
            {
                Assert.That(auths,          Is.Zero,                         explanation);
                Assert.That(result.Status,  Is.EqualTo(SendStatus.Success),  explanation);
            }

        }

        #endregion

    }

}
