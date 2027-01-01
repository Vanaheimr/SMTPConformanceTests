using System.Text;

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
    /// What an application hands over to be sent, and what of it is: a message that was received
    /// before and has the trace of that, and a list of recipients with one that is none. By all the
    /// ways there are - MailSender with a message, its text or its octets, and the submission client.
    /// </summary>
    [TestFixture]
    public sealed class SendingTests
    {

        #region Setup

        public enum Way { Envelope, Text, Octets, Direct, Submission }

        private static String MessageWith(String Fields)

            => Fields +
               "From: <app@client.example>\r\n" +
               "To: <you@scripted.test>\r\n" +
               "Subject: sent on\r\n" +
               "Date: Fri, 01 Jan 2027 10:00:00 +0000\r\n" +
               "Message-ID: <sent-on@client.example>\r\n" +
               "\r\n" +
               "Return-Path: <body@client.example>\r\n";

        /// <summary>
        /// Send the message by the given way: its lines as they were queued, or came to the server.
        /// </summary>
        private static async Task<String[]> Send(Way Way, String Message)
        {

            var queue     = new CapturingMailQueue();
            var logger    = new CapturingLogger();
            var script    = new SmtpServerScript();
            await using var server = ScriptedSmtpServer.Start(script);
            var envelope  = new EMailEnvelop(EMail.Parse(Message.TrimEnd('\r', '\n').Split("\r\n")));

            switch (Way)
            {

                case Way.Envelope:
                    await new MailSender(queue, logger).SendAsync(envelope);
                    break;

                case Way.Text:
                    await new MailSender(queue, logger).SendAsync("app@client.example", [ "you@scripted.test" ], Message);
                    break;

                case Way.Octets:
                    await new MailSender(queue, logger).SendAsync("app@client.example", [ "you@scripted.test" ], Encoding.UTF8.GetBytes(Message));
                    break;

                case Way.Direct:
                    var relay = new SMTPOutboundClient(new SmtpOutboundConfig {
                                                           LocalHostname               = "relay.hermod.test",
                                                           SmartHost                   = "127.0.0.1",
                                                           SmartHostPort               = IPPort.Parse(server.Port),
                                                           RemoteCertificateValidator  = (_, _, _, _) => true
                                                       }, null, new StubDnsClient(), logger);
                    Assert.That((await new MailSender(queue, logger, relay).SendDirectAsync(envelope)).Single().Result.Status, Is.EqualTo(SendStatus.Success), server.Transcript);
                    break;

                case Way.Submission:
                    using (var client = new SMTPSubmissionClient(DomainName.Parse("127.0.0.1"), IPPort.Parse(server.Port), LocalDomain: "client.example", UseTLS: TLSUsage.NoTLS))
                        Assert.That(await client.Send(envelope, NumberOfRetries: 0), Is.EqualTo(MailSentStatus.ok), server.Transcript);
                    break;

            }

            await server.WhenIdleAsync();

            return queue.Queued.Count > 0
                       ? Encoding.UTF8.GetString(queue.Queued.Single().MessageOctets ?? Encoding.UTF8.GetBytes(queue.Queued.Single().MessageContent)).Split("\r\n")
                       : [ .. script.Transactions.Single().DataLines.Select(line => line.Latin1) ];

        }

        #endregion

        #region C-35: a Return-Path in a message that is sent

        private static IEnumerable<TestCaseData> Received()
        {
            foreach (var way in Enum.GetValues<Way>())
            {
                yield return new TestCaseData(way, "Return-Path: <bounces@list.example>\r\n").SetName($"A message is sent without the Return-Path it was received with: {way}").SetCategory(TestCategories.KnownIssue);
                yield return new TestCaseData(way, "return-path:\r\n <bounces@list.example>\r\nReceived: from a.example by b.example; Fri, 01 Jan 2027 09:00:00 +0000\r\n").SetName($"A message is sent without the Return-Path it was received with: {way}, folded, before a Received").SetCategory(TestCategories.KnownIssue);
                yield return new TestCaseData(way, "Received: from a.example by b.example; Fri, 01 Jan 2027 09:00:00 +0000\r\n").SetName($"A message is sent without the Return-Path it was received with: {way}, one without (a guard)");
            }
        }

        [TestCaseSource(nameof(Received))]
        [Description("RFC 5321 §4.4: \"A message-originating SMTP system SHOULD NOT send a message that already contains a Return-path header field\" - a SHOULD: a mail from a mailbox that is sent on has one, of the sender before. \"For this to be unambiguous, exactly one return path SHOULD be present when the message is delivered\", and no relay on the way may take it out")]
        [Property("Finding", "C-35")]
        public async Task A_message_is_sent_without_the_Return_Path_it_was_received_with(Way Way, String Fields)
        {

            var lines  = await Send(Way, MessageWith(Fields));
            var header = lines.TakeWhile(line => line.Length > 0).ToArray();
            var body   = lines.SkipWhile(line => line.Length > 0).Skip(1).Where(line => line.Length > 0).ToArray();

            Assert.Multiple(() => {
                Assert.That(header.Where(line => line.StartsWith("Return-Path", StringComparison.OrdinalIgnoreCase) || line.Contains("bounces@")), Is.Empty);
                Assert.That(header.Count(line => line.StartsWith("Received:")),                       Is.EqualTo(Fields.Contains("Received:") ? 1 : 0), "the rest of the trace stays");
                Assert.That(header, Has.One.EqualTo("Message-ID: <sent-on@client.example>"));
                Assert.That(body,   Is.EqualTo(new[] { "Return-Path: <body@client.example>" }),       "what reads like the field in the body is none");
            });

        }

        #endregion

        #region C-36: a recipient that is none

        [TestCase("you@scripted.test", "alice",   Category = TestCategories.KnownIssue)]
        [TestCase("you@scripted.test", "",        Category = TestCategories.KnownIssue)]
        [TestCase("alice",             "bob")]
        [TestCase("you@scripted.test", "me@scripted.test")]
        [Description("No requirement of an RFC on a library: RFC 5321 §2.1 has a client \"transfer mail messages to one or more SMTP servers, or report its failure to do so\" - of two recipients one has no domain, and is not sent to: the application is told, whatever becomes of the other")]
        [Property("Finding", "C-36")]
        public async Task A_recipient_without_a_domain_is_not_passed_over_in_silence(String First, String Second)
        {

            var queue     = new CapturingMailQueue();
            var refused   = false;

            try
            {
                await new MailSender(queue, new CapturingLogger()).SendAsync("app@client.example", [ First, Second ], MessageWith(""));
            }
            catch (ArgumentException)
            {
                refused   = true;
            }

            var queued    = queue.Queued.SelectMany(mail => mail.EnvelopeTo).ToArray();

            Assert.That(refused || queued.Length == 2, Is.True, $"queued for {String.Join(", ", queued)}, and nothing said of the other");

        }

        #endregion

    }

}
