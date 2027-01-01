using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// A keyword of the EHLO reply with parameters that it does not have today. RFC 6531 §3.1 says what a client
    /// does then: as if they were not there.
    /// </summary>
    public sealed partial class SubmissionClientTests
    {

        #region C-37: parameters behind SMTPUTF8

        [Test(Description = "RFC 6531 §3.1, 3: \"The SMTPUTF8-aware SMTP client MUST ignore any parameters if they appear for this keyword; that is, the SMTPUTF8-aware SMTP client MUST behave as if the parameters do not appear\" - an internationalized message goes to a server that answers \"250-SMTPUTF8 FUTURE=1\"")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "C-37")]
        public async Task Parameters_behind_SMTPUTF8_are_ignored()
        {

            var script = new SmtpServerScript { Extensions = [ .. WithoutSmtpUtf8, "SMTPUTF8 FUTURE=1" ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.NoTLS);

            var result = await client.Send(Utf8Message("Jörg <jörg@example.org>", "alice@example.org", "hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.Multiple(() => {
                Assert.That(result,                                             Is.EqualTo(MailSentStatus.ok),                         Explain(server));
                Assert.That(script.Transactions.FirstOrDefault()?.MailFromLine, Does.Contain(" SMTPUTF8").And.Not.Contain("FUTURE"),   Explain(server));
            });

        }


        [Test(Description = "RFC 5321 §4.1.1.1: ehlo-keyword is a word of its own - \"SMTPUTF8X\" is another extension: a guard for C-37")]
        [Property("Finding", "C-37")]
        public async Task Another_keyword_that_begins_the_same_is_another_one()
        {

            var script = new SmtpServerScript { Extensions = [ .. WithoutSmtpUtf8, "SMTPUTF8X" ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.NoTLS);

            var result = await client.Send(Utf8Message("Jörg <jörg@example.org>", "alice@example.org", "hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.That(result, Is.EqualTo(MailSentStatus.SmtpUtf8NotSupported), Explain(server));

        }

        #endregion

    }

}
