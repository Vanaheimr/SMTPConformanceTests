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

        #region C-30: the EHLO after STARTTLS

        public static IEnumerable<TestCaseData> RefusedEhloInsideTls()
        {

            static TestCaseData Case(String Reply, String What)
                => new TestCaseData(Reply).SetName($"No mail transaction after the EHLO inside TLS was refused: {What}")
                                          .SetProperty("Finding", "C-30");

            yield return Case("554 5.7.1 Not you",                    "554");
            yield return Case("421 4.3.2 Service shutting down",      "421");
            yield return Case("451 4.3.0 Try again later",            "451");
            yield return Case("550 5.7.1 Access denied",              "550");

        }


        [TestCaseSource(nameof(RefusedEhloInsideTls))]
        [Description("RFC 3207 §4.2: \"Upon completion of the TLS handshake, the SMTP protocol is reset to the initial state\"; RFC 5321 §4.1.1.1: \"In any event, a client MUST issue HELO or EHLO before starting a mail transaction\" - an EHLO the server refused is none, and the client starts no transaction until a HELO or EHLO is accepted")]
        public async Task No_mail_transaction_after_a_refused_EHLO_inside_TLS(String Reply)
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), EhloReplyInTls = [ Reply ] };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS);

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var insideTls = script.Commands.Where(command => command.Tls).Select(command => command.Line).ToList();
            var mail      = insideTls.FindIndex(line => line.StartsWith("MAIL", StringComparison.OrdinalIgnoreCase));

            // RFC 5321 §3.2: to a 500, 501, 502 or 550 a client may fall back to HELO - which the
            // scripted server accepts.
            var fellBack  = mail >= 0 && insideTls.Take(mail).Any(line => line.StartsWith("HELO", StringComparison.OrdinalIgnoreCase));

            Assert.Multiple(() => {
                Assert.That(mail < 0 || fellBack, Is.True, "a MAIL inside TLS with no HELO or EHLO accepted before it" + Explain(server));
                if (!fellBack)
                    Assert.That(result, Is.Not.EqualTo(MailSentStatus.ok), "the message went in a session the server refused" + Explain(server));
            });

        }


        [Test(Description = "RFC 3207 §4.2: the client sends EHLO again inside TLS, and with the server's 250 sends the message there (a guard for C-30)")]
        [Property("Finding", "C-30")]
        public async Task The_message_goes_after_an_accepted_EHLO_inside_TLS()
        {

            var script = new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate() };
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server, TLSUsage.STARTTLS);

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var insideTls = script.Commands.Where(command => command.Tls).Select(command => command.Line).ToList();

            Assert.Multiple(() => {
                Assert.That(result,                                   Is.EqualTo(MailSentStatus.ok),     Explain(server));
                Assert.That(insideTls.FirstOrDefault(),               Does.StartWith("EHLO "),           Explain(server));
                Assert.That(script.Transactions.Single().Tls,         Is.True,                           Explain(server));
            });

        }

        #endregion

    }

}
