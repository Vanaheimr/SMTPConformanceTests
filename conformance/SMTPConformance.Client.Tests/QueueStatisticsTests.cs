using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What an administrator is told of the relay's queue (QueueStatistics). No RFC has anything on it.
    /// </summary>
    [TestFixture]
    public sealed class QueueStatisticsTests
    {

        [Test(Description = "No RFC: the statistics of a queue count its messages by what they are - waiting, being delivered, deferred, failed, delivered")]
        [Property("Finding", "O-68")]
        [Category(TestCategories.KnownIssue)]
        public async Task The_statistics_count_the_messages_by_their_state()
        {

            var directory = Directory.CreateTempSubdirectory("smtp-statistics-").FullName;

            try
            {

                using var queue = new FileMailQueue(directory, new CapturingLogger());
                var sender      = new MailSender(queue, new CapturingLogger());

                foreach (var (status, count) in new[] { (QueueItemStatus.Pending, 1), (QueueItemStatus.Processing, 2), (QueueItemStatus.Deferred, 3), (QueueItemStatus.Failed, 4), (QueueItemStatus.Delivered, 5) })
                    for (var i = 0; i < count; i++)
                    {
                        var mail    = (await queue.GetByIdAsync((await sender.SendAsync("app@client.example", [ "you@outbound.test" ], "From: app@client.example\r\n\r\nx\r\n")).Single()))!;
                        mail.Status = status;
                        await queue.UpdateAsync(mail);
                    }

                var statistics = await queue.GetStatisticsAsync();

                Assert.Multiple(() => {
                    Assert.That(statistics.PendingCount,     Is.EqualTo(1),   "waiting");
                    Assert.That(statistics.ProcessingCount,  Is.EqualTo(2),   "being delivered");
                    Assert.That(statistics.DeferredCount,    Is.EqualTo(3),   "deferred");
                    Assert.That(statistics.FailedCount,      Is.EqualTo(4),   "failed");
                    Assert.That(statistics.DeliveredCount,   Is.EqualTo(5),   "delivered");
                    Assert.That(statistics.TotalCount,       Is.EqualTo(15),  "all of them");
                });

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }


        [Test(Description = "An empty queue has nothing to count - a guard for O-68")]
        [Property("Finding", "O-68")]
        public async Task An_empty_queue_has_nothing_to_count()

            => Assert.That(await new CapturingMailQueue().GetStatisticsAsync(), Is.EqualTo(new QueueStatistics(0, 0, 0, 0, 0, 0)));

    }

}
