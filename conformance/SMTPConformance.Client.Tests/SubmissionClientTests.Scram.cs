using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests;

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
                                                                                                           String?      Suffix          = null)
    {

        var script = new SmtpServerScript {
                         Certificate     = TestCertificate.CreateServerCertificate(),
                         AuthMechanisms  = [ "SCRAM-SHA-256" ],
                         ScramPassword   = ServerPassword,
                         ScramEnding     = Ending,
                         ScramServerFirstPrefix  = Prefix,
                         ScramServerFirstSuffix  = Suffix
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
    [Category(TestCategories.KnownIssue)]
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

}
