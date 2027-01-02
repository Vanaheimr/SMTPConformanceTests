using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Tls.Tests
{

    /// <summary>
    /// How the server ends a TLS connection (RFC 8446 §6.1, RFC 5246 §7.2.1).
    /// </summary>
    [TestFixture]
    public sealed class TlsClosureTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true };


        [TestCase(false, "QUIT",     TestName = "The server ends TLS with an alert: after QUIT, STARTTLS")]
        [TestCase(true,  "QUIT",     TestName = "The server ends TLS with an alert: after QUIT, implicit TLS")]
        [TestCase(true,  "garbage",  TestName = "The server ends TLS with an alert: after the 421 for too many errors, implicit TLS")]
        [Description("RFC 8446 §6.1: \"Each party MUST send a \"close_notify\" alert before closing its write side of the connection, unless it has already sent some error alert\" - without it a client cannot tell the end of the session from a connection somebody else has cut")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "S-111")]
        public async Task The_server_ends_tls_with_an_alert(Boolean Implicit, String Last)
        {

            var (client, _) = Implicit
                                  ? await Server.ConnectImplicitTlsAsync()
                                  : await Server.ConnectMtaAsync();
            await using var __ = client;

            if (!Implicit)
            {
                await client.EhloAsync();
                await client.StartTlsAsync();
            }

            await client.EhloAsync();

            for (var i = 0; i < 100 && await client.TryCommandAsync(Last) is { } reply && reply.Code is not (221 or 421); i++)
            { }

            // A 421 for too many errors is a reply of its own, behind that to the last command.
            while (await client.TryReadReplyAsync(TimeSpan.FromSeconds(5)) is not null)
            { }

            Assert.That(client.Records?.EndsWithAnAlert, Is.True, client.Records + Explain(client));

        }


        [Test(Description = "RFC 8446 §6.1: an alert the peer does send is seen as one - a guard for the tap, and for S-111 and C-38")]
        [Property("Finding", "S-111")]
        public async Task An_alert_that_is_sent_is_seen()
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(async session => {
                                         await session.UpgradeToTlsAsServerAsync(TestCertificate.CreateServerCertificate());
                                         await script.RunAsync(session);
                                         await session.Tls!.ShutdownAsync();
                                     });

            var (client, _) = await RawSmtpClient.ConnectAndGreetAsync("127.0.0.1", server.Port, ImplicitTls: true);
            await using var __ = client;

            await client.CommandAsync("QUIT");
            await client.TryReadReplyAsync(TimeSpan.FromSeconds(5));

            Assert.That(client.Records?.EndsWithAnAlert, Is.True, client.Records + Explain(client));

        }


        [Test(Description = "RFC 8446 §6.1: the tap tells an alert from the end of the connection - the client here is sent none before the server has anything to end: a guard for S-111")]
        [Property("Finding", "S-111")]
        public async Task No_alert_is_sent_while_the_session_goes_on()
        {

            var (client, _) = await Server.ConnectImplicitTlsAsync();
            await using var __ = client;

            await client.EhloAsync();
            var reply = await client.CommandAsync("NOOP");

            Assert.Multiple(() => {
                Assert.That(reply.Code,                       Is.EqualTo(250), Explain(client));
                Assert.That(client.Records?.Records,          Is.Not.Empty,    Explain(client));
                Assert.That(client.Records?.EndsWithAnAlert,  Is.False,        client.Records + Explain(client));
            });

        }

    }

}
