using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 §2.4: "The local-part of a mailbox MUST BE treated as case sensitive. Therefore,
    /// SMTP implementations MUST take care to preserve the case of mailbox local-parts. In
    /// particular, for some hosts, the user "smith" is different from the user "Smith"." What the
    /// submission client makes of the mailboxes a message names.
    /// </summary>
    public sealed partial class SubmissionClientTests
    {

        #region The case of a local-part, submitted

        private static String? PathOf(String? Line)
            => Line is null ? null : Line[(Line.IndexOf('<') + 1)..Line.IndexOf('>')];

        private static EMailEnvelop MessageBetween(String From, params String[] Fields)
            => new (EMail.Parse([
                        "From: " + From,
                        .. Fields,
                        "Subject: client conformance",
                        "Content-Type: text/plain; charset=utf-8",
                        "",
                        "hello"
                    ]));


        [Test(Description = "RFC 5321 §2.4: \"SMTP implementations MUST take care to preserve the case of mailbox local-parts\" - MAIL FROM and RCPT TO name the mailboxes as the message does")]
        public async Task The_client_keeps_the_case_of_the_local_parts()
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server);

            await client.Send(MessageBetween("John.Doe@client.example", "To: Bob.Smith@scripted.test"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            var transaction = script.Transactions.SingleOrDefault();

            Assert.That(transaction, Is.Not.Null, Explain(server));
            Assert.Multiple(() => {
                Assert.That(PathOf(transaction!.MailFromLine),              Is.EqualTo("John.Doe@client.example"),          Explain(server));
                Assert.That(transaction.RcptToLines.Select(l => PathOf(l)), Is.EqualTo(new[] { "Bob.Smith@scripted.test" }), Explain(server));
            });

        }


        public static IEnumerable<TestCaseData> RecipientsThatDifferInCaseAlone()
        {

            TestCaseData Case(String Where, params String[] Fields)
                => new TestCaseData((Object) Fields).SetName($"Smith and smith are two recipients: {Where}")
                                                    .SetProperty("Finding", "C-27");

            yield return Case("To and Cc",      "To: Smith@scripted.test",                          "Cc: smith@scripted.test");
            yield return Case("To and Bcc",     "To: Smith@scripted.test",                          "Bcc: smith@scripted.test");
            yield return Case("both in To",     "To: Smith@scripted.test, smith@scripted.test");

        }

        [TestCaseSource(nameof(RecipientsThatDifferInCaseAlone))]
        [Description("RFC 5321 §2.4: \"for some hosts, the user \"smith\" is different from the user \"Smith\"\" - the client cannot know whether the server's host is one of them: two mailboxes whose local-parts differ in case alone are two RCPTs")]
        public async Task Recipients_that_differ_in_case_alone_are_two_recipients(String[] Fields)
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server);

            await client.Send(MessageBetween("app@client.example", Fields), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.That(script.Transactions.SelectMany(t => t.RcptToLines).Select(l => PathOf(l)),
                        Is.EquivalentTo(new[] { "Smith@scripted.test", "smith@scripted.test" }),
                        Explain(server));

        }


        [Test(Description = "RFC 5321 §2.4: \"Mailbox domains follow normal DNS rules and are hence not case sensitive\" - the same local-part at a domain written in two cases is one mailbox: one RCPT")]
        public async Task A_mailbox_whose_domain_differs_in_case_alone_is_one_recipient()
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);
            using var client = ClientFor(server);

            await client.Send(MessageBetween("app@client.example", "To: smith@scripted.test", "Cc: smith@SCRIPTED.test"), NumberOfRetries: 0);
            await server.WhenIdleAsync();

            Assert.That(script.Transactions.SelectMany(t => t.RcptToLines).ToArray(), Has.Length.EqualTo(1), Explain(server));

        }

        #endregion

    }

}
