using NUnit.Framework;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §4.5.3.2.7: the timeout of a server that waits for its client - here for the TLS
    /// handshake it was asked for with STARTTLS (RFC 3207 §4), or that an implicit-TLS port begins
    /// with (RFC 8314 §3.3).
    /// </summary>
    [TestFixture]
    public sealed class HandshakeTimeoutTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true, SessionTimeout = TimeSpan.FromSeconds(2) };


        /// <summary>
        /// The first octets of a ClientHello, whose record says there are 512.
        /// </summary>
        private static readonly Byte[] BeginningOfAClientHello = [ 0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xFC, 0x03, 0x03 ];

        private Task<RawSmtpClient> AskedForTls(Boolean ImplicitTls)
            => AskedForTls(Server, ImplicitTls);

        private async Task<RawSmtpClient> AskedForTls(HermodSmtpServerFixture Server, Boolean ImplicitTls)
        {

            if (ImplicitTls)
                return await RawSmtpClient.ConnectAsync(Server.Host, Server.ImplicitTlsPort);

            var (client, _) = await Server.ConnectMtaAsync();

            await client.EhloAsync();
            Assert.That((await client.CommandAsync("STARTTLS")).Code, Is.EqualTo(220), Explain(client));

            return client;

        }


        [TestCase(false,  false,  TestName = "A_client_that_does_not_go_on_with_the_TLS_handshake_is_timed_out(STARTTLS, silent)")]
        [TestCase(false,  true,   TestName = "A_client_that_does_not_go_on_with_the_TLS_handshake_is_timed_out(STARTTLS, half a ClientHello)")]
        [TestCase(true,   false,  TestName = "A_client_that_does_not_go_on_with_the_TLS_handshake_is_timed_out(the implicit-TLS port, silent)")]
        [Description("RFC 5321 §4.5.3.2.7: \"An SMTP server SHOULD have a timeout of at least 5 minutes while it is awaiting the next command from the sender\" - it has one, and it does not hold while the server waits for the TLS handshake: the session, and its place among those the server allows, stay taken until the client goes")]
        [Property("Finding", "S-96")]
        public async Task A_client_that_does_not_go_on_with_the_TLS_handshake_is_timed_out(Boolean ImplicitTls, Boolean Begun)
        {

            await using var client = await AskedForTls(ImplicitTls);

            if (Begun)
                await client.WriteRawAsync(BeginningOfAClientHello);

            Assert.That(await client.ClosesWithinAsync(TimeSpan.FromSeconds(10)), Is.True,
                        "with a session timeout of 2 seconds, the server closes the connection within 10" + Explain(client));

        }


        [TestCase(false,  TestName = "A_client_that_begins_the_TLS_handshake_in_time_is_served(STARTTLS)")]
        [TestCase(true,   TestName = "A_client_that_begins_the_TLS_handshake_in_time_is_served(the implicit-TLS port)")]
        [Description("RFC 5321 §4.5.3.2.7: a client that takes a second before its ClientHello is within the timeout, and the session goes on inside TLS - a guard")]
        [Property("Finding", "S-96")]
        public async Task A_client_that_begins_the_TLS_handshake_in_time_is_served(Boolean ImplicitTls)
        {

            // Not the two seconds of the other tests: the handshake has to be over within them, and on a
            // machine that is busy the second that is left is not enough for one.
            await using var server = await HermodSmtpServerFixture.StartAsync(new() { EnableTls = true, SessionTimeout = TimeSpan.FromSeconds(20) });
            await using var client = await AskedForTls(server, ImplicitTls);

            await Task.Delay(TimeSpan.FromSeconds(1));
            await client.UpgradeToTlsAsClientAsync("localhost");

            if (ImplicitTls)
                Assert.That((await client.ReadReplyAsync()).Code, Is.EqualTo(220), "the greeting" + $"\n{client.Transcript}\n{server.Log}");

            Assert.That((await client.CommandAsync("EHLO client.example")).Code, Is.EqualTo(250), $"\n{client.Transcript}\n{server.Log}");

        }

    }

}
