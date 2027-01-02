using System.Collections.Concurrent;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 8689 §4.1, §5: what becomes of REQUIRETLS when a message stays here - with the
    /// application that takes the mail of signed-in clients, and in the report on a delivery into a
    /// local mailbox.
    /// </summary>
    [TestFixture]
    public sealed class RequireTlsReceiptTests
    {

        /// <summary>
        /// An application that takes every message, and is told nothing but what the interface tells it.
        /// </summary>
        private sealed class Application : IMailSubmission
        {

            public readonly ConcurrentQueue<String> Taken = new();

            public Task<SMTPRefusal?> CheckSenderAsync(String User, String EnvelopeFrom, CancellationToken CancellationToken = default)
                => Task.FromResult<SMTPRefusal?>(null);

            public Task<SMTPRefusal?> SubmitAsync(EMailMessage Message, String User, String EnvelopeFrom, IReadOnlyList<String> EnvelopeTo, CancellationToken CancellationToken = default)
            {
                Taken.Enqueue(String.Join(", ", EnvelopeTo));
                return Task.FromResult<SMTPRefusal?>(null);
            }

        }

        private static String Explain(HermodSmtpServerFixture Server, RawSmtpClient Client)
            => $"\n--- wire ---\n{Client.Transcript}\n--- server log ---\n{String.Join('\n', Server.Log.Lines.TakeLast(20))}";


        [TestCase(" REQUIRETLS",  false,  Category = TestCategories.KnownIssue)]
        [TestCase("",             true)]
        [Property("Finding", "S-121")]
        [Description("RFC 8689 §4.1: \"Upon receipt of the REQUIRETLS option on a MAIL FROM command during the receipt of a message, an SMTP server MUST tag that message as needing REQUIRETLS handling\" - an application that takes submitted mail and is not told of the option sends the message on without it: the server does not say 250 to what it cannot pass on")]
        public async Task REQUIRETLS_is_not_taken_for_an_application_that_does_not_hear_of_it(String Parameter, Boolean Taken)
        {

            var application        = new Application();
            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { EnableTls = true, MailSubmission = application });
            await using var client = await server.ConnectSignedInAsync();

            var mail  = await client.CommandAsync($"MAIL FROM:<alice@hermod.test>{Parameter}");
            var last  = mail;

            if (mail.Code == 250)
            {
                last = await client.CommandAsync("RCPT TO:<bob@elsewhere.example>");
                if (last.Code == 250)
                    last = (await client.DataAsync(RawSmtpClientExtensions.Message("alice@hermod.test", "bob@elsewhere.example", "secret", "x"))).Final ?? last;
            }

            Assert.Multiple(() => {
                Assert.That(last.Class,                Is.EqualTo(Taken ? 2 : 5),  Explain(server, client));
                Assert.That(application.Taken.Count,   Is.EqualTo(Taken ? 1 : 0),  Explain(server, client));
            });

        }


        [TestCase(" REQUIRETLS",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("",             false)]
        [Property("Finding", "D-31")]
        [Description("RFC 8689 §5: \"Non-delivery (\"bounce\") messages usually contain important metadata about the message to which they refer, including the original message header. They therefore MUST be protected in the same manner as the original message\". It says so of non-delivery messages; the report on a delivery (RFC 3461 §5.2.2) has the very same header in it")]
        public async Task The_report_on_a_local_delivery_is_protected_as_the_message_was(String Parameter, Boolean RequiresTls)
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { EnableTls = true });
            var (client, _)        = await server.ConnectMtaAsync();
            await using var _1     = client;

            await client.EhloAsync();
            await client.StartTlsAsync();
            await client.EhloAsync();

            var mail  = await client.CommandAsync($"MAIL FROM:<sender@client.example>{Parameter}");
            var rcpt  = await client.CommandAsync("RCPT TO:<alice@hermod.test> NOTIFY=SUCCESS");
            var final = (await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", "metadata", "x"))).Final;

            Assert.That(new[] { mail.Code, rcpt.Code, final?.Code }, Is.EqualTo(new Int32?[] { 250, 250, 250 }), Explain(server, client));

            for (var i = 0; i < 100 && server.Queue.Queued.Count == 0; i++)
                await Task.Delay(50);

            var report = server.Queue.Queued.Single();

            Assert.Multiple(() => {
                Assert.That(report.EnvelopeTo,  Is.EqualTo(new[] { "sender@client.example" }));
                Assert.That(report.MessageContent,  Does.Contain("Action: delivered"));
                Assert.That(report.RequireTls,  Is.EqualTo(RequiresTls),    "the report goes with REQUIRETLS as the message did");
            });

        }


        [TestCase(" REQUIRETLS",  true,   Category = TestCategories.KnownIssue)]
        [TestCase("",             false)]
        [Property("Finding", "K-27")]
        [Description("RFC 8689 §6: \"Mediators that reoriginate messages should apply REQUIRETLS requirements in incoming messages (both requiring TLS transmission and requesting that TLS not be required) to the reoriginated messages to the extent feasible\" - a receipt written by the server itself (EnableAutoMdn), with the header of the message in it, is one of these; a should")]
        public async Task The_receipt_for_a_message_is_protected_as_the_message_was(String Parameter, Boolean RequiresTls)
        {

            await using var server = await HermodSmtpServerFixture.StartAsync(new HermodSmtpServerFixtureOptions { EnableTls = true, EnableAutoMdn = true });
            var (client, _)        = await server.ConnectMtaAsync();
            await using var _1     = client;

            await client.EhloAsync();
            await client.StartTlsAsync();
            await client.EhloAsync();

            var mail  = await client.CommandAsync($"MAIL FROM:<sender@client.example>{Parameter}");
            var rcpt  = await client.CommandAsync("RCPT TO:<alice@hermod.test>");
            var final = (await client.DataAsync("Disposition-Notification-To: sender@client.example\r\n" + RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", "metadata", "x"))).Final;

            Assert.That(new[] { mail.Code, rcpt.Code, final?.Code }, Is.EqualTo(new Int32?[] { 250, 250, 250 }), Explain(server, client));

            var receipt = server.Queue.Queued.Single();

            Assert.Multiple(() => {
                Assert.That(receipt.MessageContent,  Does.Contain("disposition-notification"));
                Assert.That(receipt.RequireTls,      Is.EqualTo(RequiresTls), "the receipt goes with REQUIRETLS as the message did");
            });

        }

    }

}
