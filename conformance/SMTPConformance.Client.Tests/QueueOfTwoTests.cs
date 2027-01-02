using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// One directory of queued messages, and two that open it: a server that is started while the
    /// one before it is still delivering - sockets can be handed over from the one to the other.
    /// </summary>
    [TestFixture]
    public sealed class QueueOfTwoTests
    {

        private String directory = "";

        [SetUp]
        public void CreateDirectory()
            => directory = Directory.CreateTempSubdirectory("smtp-queue-of-two-").FullName;

        [TearDown]
        public void DeleteDirectory()
            => Directory.Delete(directory, recursive: true);


        [Test(Description = "RFC 5321 §6.1: a receiver that has taken a message \"is accepting responsibility for delivering or relaying the message\" - once. A message that is being delivered belongs to who delivers it: a second queue that is opened on the same directory took it for one a crash had left, and delivered it as well. No RFC says what a second one does instead - not opening is an answer, too")]
        [Property("Finding", "O-74")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_message_that_is_being_delivered_is_not_taken_by_a_second_queue()
        {

            var logger       = new CapturingLogger();
            using var first  = new FileMailQueue(directory, logger);
            var id           = (await new MailSender(first, logger).SendAsync("app@client.example", [ "you@outbound.test" ], "From: app@client.example\r\n\r\nx\r\n")).Single();
            var mail         = (await first.GetByIdAsync(id))!;
            mail.Status      = QueueItemStatus.Processing;
            await first.UpdateAsync(mail);

            FileMailQueue second;

            try
            {
                second = new FileMailQueue(directory, logger);
            }
            catch (IOException)
            {
                Assert.Pass("It is not opened twice.");
                return;
            }

            using (second)
                Assert.Multiple(async () => {
                    Assert.That(second.NewMailReader.TryRead(out _),                         Is.False, "the message is handed out a second time");
                    Assert.That((await second.GetDueAsync()).Select(due => due.Id),          Is.Empty, "the message is due a second time");
                });

        }


        [Test(Description = "The guard for O-74: a message that was being delivered when the queue was closed is tried again by the next one")]
        [Property("Finding", "O-74")]
        public async Task A_message_that_was_being_delivered_when_the_queue_was_closed_is_tried_again()
        {

            var logger = new CapturingLogger();
            String id;

            using (var first = new FileMailQueue(directory, logger))
            {
                id           = (await new MailSender(first, logger).SendAsync("app@client.example", [ "you@outbound.test" ], "From: app@client.example\r\n\r\nx\r\n")).Single();
                var mail     = (await first.GetByIdAsync(id))!;
                mail.Status  = QueueItemStatus.Processing;
                await first.UpdateAsync(mail);
            }

            using var second = new FileMailQueue(directory, logger);

            Assert.That((await second.GetDueAsync()).Select(due => due.Id), Is.EqualTo(new[] { id }));

        }

    }

}
