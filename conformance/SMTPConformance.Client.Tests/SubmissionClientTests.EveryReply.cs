using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    public sealed partial class SubmissionClientTests
    {

        [TestCase("", Category = TestCategories.KnownIssue)]
        [TestCase("PIPELINING", Category = TestCategories.KnownIssue)]
        [TestCase("CHUNKING", Category = TestCategories.KnownIssue)]
        [TestCase("PIPELINING CHUNKING", Category = TestCategories.KnownIssue)]
        [Description("RFC 5321 §3.3, §4.2.1: the submission client tells of each of three recipients what the server answered for it, and is successful when all of them got the message, and then only. \"An SMTP client MUST determine its actions only by the reply code\" (§4.2), and 4yz and 5yz ask for opposite ones: the reply that refused the message is in the result. \"message data MUST NOT be sent unless a 354 reply is received\" - every combination of replies to MAIL, RCPT, DATA and the message, with and without PIPELINING and CHUNKING")]
        [Property("Finding", "C-47")]
        public async Task The_result_is_what_the_server_answered(String Extensions)
        {

            var extensions  = Extensions.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var wrong       = new ConcurrentQueue<String>();
            var cases       = EveryReply.All(WithData: !extensions.Contains("CHUNKING")).ToArray();

            await Parallel.ForEachAsync(cases, new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (replies, _) => {

                var script              = replies.Script(extensions);
                await using var server  = ScriptedSmtpServer.Start(script);
                using var client        = ClientFor(server);

                var envelope  = new EMailEnvelop(new EMailAddress(SimpleEMailAddress.Parse("app@client.example")),
                                                 EMailAddressList.Create([ .. EveryReply.Recipients.Select(to => new EMailAddress(SimpleEMailAddress.Parse(to))) ]),
                                                 Message("hello").Mail!);
                var result    = await client.SendWithResult(envelope, NumberOfRetries: 0);
                await server.WhenIdleAsync();

                var delivered  = replies.HasData && replies.End == 250 ? replies.Rcpt.Count(code => code == 250) : 0;
                var asExpected = delivered == 3 ? result.Status == MailSentStatus.ok
                               : delivered  > 0 ? result.Status == MailSentStatus.PartiallySent
                               : result.Status is not (MailSentStatus.ok or MailSentStatus.PartiallySent);
                var rcpt       = result.Recipients.Select(recipient => (Int32) recipient.StatusCode).ToArray();
                var data       = script.Transactions.Any(transaction => transaction.DataLines.Count > 0 || transaction.UsedBdat);

                // The reply that refused the message: what the caller needs to know whether to send it again.
                var refusal    = replies.Mail != 250 ? replies.Mail : !replies.Rcpt.Contains(250) ? (Int32?) null : replies.Data != 354 ? replies.Data : replies.End;
                var told       = refusal is null || (Int32?) result.StatusCode == refusal;

                if (!asExpected || !told || data != replies.HasData || (replies.Mail == 250 && !rcpt.SequenceEqual(replies.Rcpt)))
                    wrong.Enqueue($"{replies}: {result.Status} {(Int32?) result.StatusCode} {String.Join("/", rcpt)}, data {data}");

            });

            Assert.That(cases,  Has.Length.GreaterThan(80));
            Assert.That(wrong,  Is.Empty, String.Join("\n", wrong.Order().Take(20)));

        }

    }

}
