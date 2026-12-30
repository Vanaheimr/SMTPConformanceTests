using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §3.8, §4.2.5, §6.1: what the server answers at the end of data when its relay
    /// queue fails - and what of the message it has delivered or queued by then.
    /// </summary>
    [TestFixture]
    public sealed class QueueFailureTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true };


        [TearDown]
        public void NoQueueFailure()
            => Server.Queue.FailWhen = null;


        /// <summary>
        /// Signed in as alice, a message marked <paramref name="Marker"/> to the given recipients:
        /// MAIL, the RCPTs, DATA, the message. Returns the replies to the RCPTs and the reply to
        /// the end of data - null when the connection closed instead.
        /// </summary>
        private async Task<(SmtpReply[] Rcpts, SmtpReply? Final)> SendAsync(RawSmtpClient Client, String Marker, params String[] To)
        {

            await Client.CommandAsync("MAIL FROM:<alice@hermod.test>");

            var rcpts = new List<SmtpReply>();
            foreach (var to in To)
                rcpts.Add(await Client.CommandAsync($"RCPT TO:<{to}>"));

            var data  = await Client.CommandAsync("DATA");
            Assert.That(data.Code, Is.EqualTo(354), Explain(Client));

            await Client.WriteRawAsync(Encoding.UTF8.GetBytes(RawSmtpClientExtensions.DotStuff(RawSmtpClientExtensions.Message("alice@hermod.test", To[0], Marker, "x")) + ".\r\n"));

            return ([ .. rcpts ], await Client.TryReadReplyAsync());

        }

        private Int32 QueuedWith(String Marker)
            => Server.Queue.Queued.Count(mail => mail.MessageContent.Contains(Marker, StringComparison.Ordinal));


        [Test(Description = "RFC 5321 §4.5.4.1: a message to two domains is queued once for each - the premise of the tests below (a guard for S-81)")]
        [Property("Finding", "S-81")]
        public async Task A_message_to_two_domains_is_queued_once_for_each()
        {

            await using var client = await Server.ConnectSignedInAsync();

            var marker          = Marker();
            var (rcpts, final)  = await SendAsync(client, marker, "bob@first.example", "carol@second.example");

            Assert.Multiple(() => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code),  Is.EqualTo(new[] { 250, 250 }),  Explain(client));
                Assert.That(final?.Code,                      Is.EqualTo(250),                 Explain(client));
                Assert.That(Server.Queue.Queued.Where(mail => mail.MessageContent.Contains(marker, StringComparison.Ordinal)).Select(mail => mail.TargetDomain),
                            Is.EquivalentTo(new[] { "first.example", "second.example" }),      Explain(client));
            });

        }


        [Test(Description = "RFC 5321 §3.8: \"An SMTP server MUST NOT intentionally close the connection under normal operational circumstances\" but after QUIT, a 421 or a timeout - a queue that fails is a transient failure, answered, as a store that fails is (RFC 5321 §4.2.5, §6.1)")]
        [Property("Finding", "S-81")]
        public async Task A_queue_that_fails_is_answered_as_a_transient_failure()
        {

            await using var client = await Server.ConnectSignedInAsync();

            var marker = Marker();
            Server.Queue.FailWhen = mail => mail.MessageContent.Contains(marker, StringComparison.Ordinal);

            var (rcpts, final) = await SendAsync(client, marker, "bob@first.example");
            var noop           = final is null ? null : await client.TryCommandAsync("NOOP");

            Assert.Multiple(() => {
                Assert.That(rcpts[0].Code,  Is.EqualTo(250),  Explain(client));
                Assert.That(final?.Class,   Is.EqualTo(4),    "the reply to the end of data" + Explain(client));
                Assert.That(noop?.Code,     Is.EqualTo(250),  "the session after it" + Explain(client));
            });

        }


        [Test(Description = "RFC 5321 §4.2.5: without a 2yz at the end of data \"The SMTP client retains responsibility for the delivery of that message\", and §3.8: a client whose connection closes treats it \"as if a 451 response had been received\" - a queue that fails for the second domain leaves the copy for the first queued, and it is relayed, and again with the client's retry; or the message is taken with 250")]
        [Property("Finding", "S-81")]
        public async Task A_queue_that_fails_for_the_second_domain_leaves_none_queued_behind_a_failure()
        {

            await using var client = await Server.ConnectSignedInAsync();

            var marker = Marker();
            Server.Queue.FailWhen = mail => mail.MessageContent.Contains(marker, StringComparison.Ordinal) && mail.TargetDomain == "second.example";

            var (rcpts, final) = await SendAsync(client, marker, "bob@first.example", "carol@second.example");
            var queued         = QueuedWith(marker);

            Assert.Multiple(() => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code),  Is.EqualTo(new[] { 250, 250 }),  Explain(client));
                Assert.That(final?.Class == 2 ? 0 : queued,   Is.Zero,
                            $"the end of data was answered with {final?.Code.ToString() ?? "a closed connection"}, and {queued} copy queued all the same: the client sends the message again, to both" + Explain(client));
            });

        }


        [Test(Description = "RFC 5321 §4.2.5, §3.8: a queue that fails for the relayed recipient after the copy for the local one is stored leaves that copy delivered behind a failure - and again with the client's retry; or the message is taken with 250")]
        [Property("Finding", "S-81")]
        public async Task A_queue_that_fails_after_the_local_copy_is_stored_leaves_none_delivered_behind_a_failure()
        {

            await using var client = await Server.ConnectSignedInAsync();

            var marker = Marker();
            Server.Queue.FailWhen = mail => mail.MessageContent.Contains(marker, StringComparison.Ordinal);

            var (rcpts, final) = await SendAsync(client, marker, "bob@hermod.test", "carol@second.example");
            var delivered      = Server.Storage.CountWithMarker(marker);

            Assert.Multiple(() => {
                Assert.That(rcpts.Select(rcpt => rcpt.Code),     Is.EqualTo(new[] { 250, 250 }),  Explain(client));
                Assert.That(final?.Class == 2 ? 0 : delivered,   Is.Zero,
                            $"the end of data was answered with {final?.Code.ToString() ?? "a closed connection"}, and {delivered} copy delivered all the same: the client sends the message again, to both" + Explain(client));
            });

        }

    }

}
