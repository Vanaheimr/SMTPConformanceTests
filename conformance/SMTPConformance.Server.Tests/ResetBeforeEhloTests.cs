using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RSET before EHLO. RFC 5321 §4.1.1.5: "It is effectively equivalent to a NOOP (i.e., it has no effect) if
    /// issued immediately after EHLO, before EHLO is issued in the session, after an end of data indicator has
    /// been sent and acknowledged, or immediately before a QUIT."
    /// </summary>
    [TestFixture]
    public sealed class ResetBeforeEhloTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true };

        #region S-104: RSET in the place of EHLO

        [Test(Description = "RFC 5321 §4.1.1.5: RSET \"has no effect\" \"before EHLO is issued in the session\"; §4.1.1.1: \"a client MUST issue HELO or EHLO before starting a mail transaction\" - MAIL is refused (503) after it as it is without it")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "S-104")]
        public async Task RSET_does_not_stand_in_for_EHLO()
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            var reset = await client.CommandAsync("RSET");
            var mail  = await client.CommandAsync("MAIL FROM:<sender@client.example>");

            Assert.Multiple(() => {
                Assert.That(reset.Code,  Is.EqualTo(250),  Explain(client));
                Assert.That(mail.Code,   Is.EqualTo(503),  Explain(client));
            });

        }


        [Test(Description = "RFC 3207 §4.2: \"Upon completion of the TLS handshake, the SMTP protocol is reset to the initial state (the state in SMTP after a server issues a 220 service ready greeting)\" - and RSET has no effect in it")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "S-104")]
        public async Task RSET_does_not_stand_in_for_EHLO_after_STARTTLS()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            await client.StartTlsAsync();
            await client.CommandAsync("RSET");

            Assert.That((await client.CommandAsync("MAIL FROM:<sender@client.example>")).Code, Is.EqualTo(503), Explain(client));

        }


        [Test(Description = "RFC 5321 §4.1.1.5: after EHLO, RSET has no effect either - a guard for S-104")]
        [Property("Finding", "S-104")]
        public async Task RSET_after_EHLO_leaves_the_session_as_it_is()
        {

            await using var client = await Server.ConnectAndEhloAsync();

            await client.CommandAsync("RSET");

            Assert.That((await client.CommandAsync("MAIL FROM:<sender@client.example>")).Code, Is.EqualTo(250), Explain(client));

        }


        [Test(Description = "RFC 5321 §4.1.1.1: without RSET, MAIL before EHLO is refused - a guard for S-104")]
        [Property("Finding", "S-104")]
        public async Task MAIL_before_EHLO_is_refused()
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            Assert.That((await client.CommandAsync("MAIL FROM:<sender@client.example>")).Code, Is.EqualTo(503), Explain(client));

        }

        #endregion

    }

}
