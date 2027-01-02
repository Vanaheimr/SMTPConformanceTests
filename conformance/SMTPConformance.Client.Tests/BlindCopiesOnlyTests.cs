using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 Appendix B: what becomes of the destination fields of a message whose envelope is
    /// made of them - when all its recipients are blind copies.
    /// </summary>
    [TestFixture]
    public sealed class BlindCopiesOnlyTests
    {

        private static EMailEnvelop Message(Boolean WithTo)

            => new (EMail.Parse([
                        "From: app@client.example",
                        .. WithTo ? new[] { "To: you@scripted.test" } : [],
                        "Bcc: secret@scripted.test",
                        "Subject: blind copies",
                        "Content-Type: text/plain; charset=utf-8",
                        "",
                        "hello"
                    ]));


        private static async Task<String> Queued(EMailEnvelop Message)
        {

            var queue = new CapturingMailQueue();

            await new MailSender(queue, new CapturingLogger()).SendAsync(Message);

            var mail  = queue.Queued.Single();

            Assert.That(mail.EnvelopeTo, Has.Member("secret@scripted.test"));

            return mail.MessageContent;

        }


        private static async Task<String> Submitted(EMailEnvelop Message)
        {

            var script = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);

            using var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"),
                                                        IPPort.Parse(server.Port),
                                                        LocalDomain:        "client.example",
                                                        UseTLS:             TLSUsage.NoTLS,
                                                        ConnectionTimeout:  TimeSpan.FromSeconds(10),
                                                        CommandTimeout:     TimeSpan.FromSeconds(10));

            Assert.That(await client.Send(Message, NumberOfRetries: 0), Is.EqualTo(MailSentStatus.ok), server.Transcript);
            await server.WhenIdleAsync();

            var transaction = script.Transactions.Single();

            Assert.That(transaction.RcptToLines, Has.Some.Contains("<secret@scripted.test>"), server.Transcript);

            return String.Join("\r\n", transaction.DataLines.Select(line => line.Utf8));

        }


        private static String[] DestinationFields(String Message)

            => [ .. Message.ReplaceLineEndings("\n").Split("\n\n")[0].Split('\n').
                            Where(line => line.StartsWith("To:",  StringComparison.OrdinalIgnoreCase) ||
                                          line.StartsWith("Cc:",  StringComparison.OrdinalIgnoreCase) ||
                                          line.StartsWith("Bcc:", StringComparison.OrdinalIgnoreCase)) ];


        private const String AppendixB = "RFC 5321 Appendix B, where no envelope is given: \"Any BCC header fields SHOULD then be removed from the header section. Once this process is completed, the remaining header fields SHOULD be checked to verify that at least one TO, CC, or BCC header field remains. If none do, then a BCC header field with no additional information SHOULD be inserted as specified in [4]\" - RFC 5322 §3.6.3: bcc = \"Bcc:\" [address-list / CFWS] CRLF";


        public static IEnumerable<TestCaseData> Senders()
        {

            static TestCaseData Case(String Name, String Finding, Func<EMailEnvelop, Task<String>> Send)
                => new TestCaseData(Send).SetName($"A message to blind copies alone goes with an empty Bcc field: {Name}").
                                          SetProperty("Finding", Finding).
                                          SetCategory(TestCategories.KnownIssue);

            yield return Case("the submission client",   "C-43", Submitted);
            yield return Case("the queue of the relay",  "O-62", Queued);

        }


        [TestCaseSource(nameof(Senders))]
        [Description(AppendixB)]
        public async Task A_message_to_blind_copies_alone_goes_with_an_empty_Bcc_field(Func<EMailEnvelop, Task<String>> Send)
        {

            var message = await Send(Message(WithTo: false));

            Assert.That(DestinationFields(message).Select(field => field.Trim()), Is.EqualTo(new[] { "Bcc:" }).IgnoreCase, message);

        }


        [Test(Description = "RFC 5322 §3.6.3, RFC 5321 Appendix B: a blind copy beside a To field is named nowhere, and no Bcc field is needed (a guard)")]
        [Property("Finding", "C-43")]
        [Property("Finding", "O-62")]
        public async Task A_blind_copy_beside_a_To_field_leaves_the_To_field_alone()
        {

            foreach (var message in new[] { await Queued(Message(WithTo: true)), await Submitted(Message(WithTo: true)) })
            {
                Assert.That(DestinationFields(message), Is.EqualTo(new[] { "To: you@scripted.test" }), message);
                Assert.That(message,                    Does.Not.Contain("secret@"));
            }

        }

    }

}
