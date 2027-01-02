using System.Runtime.InteropServices;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What a look at the queue costs. No RFC has anything on it.
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public sealed class QueueReadingTests
    {

        [StructLayout(LayoutKind.Sequential)]
        private struct IoCounters
        {
            public UInt64 Reads, Writes, Others, OctetsRead, OctetsWritten, OctetsOfOthers;
        }

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern Boolean GetProcessIoCounters(IntPtr Process, out IoCounters Counters);

        /// <summary>
        /// The octets this process has read so far, from the disk or from the cache of the system.
        /// </summary>
        private static Int64 OctetsRead()
        {

            if (OperatingSystem.IsWindows())
            {
                using var process = System.Diagnostics.Process.GetCurrentProcess();
                Assert.That(GetProcessIoCounters(process.Handle, out var counters), Is.True);
                return (Int64) counters.OctetsRead;
            }

            return Int64.Parse(File.ReadLines("/proc/self/io").First(line => line.StartsWith("rchar:"))[6..].Trim());

        }


        [TestCase(50,  Category = TestCategories.KnownIssue)]
        [TestCase( 2)]
        [Property("Finding", "O-73")]
        [Description("No RFC: a queue is looked at once a minute for what is due. Here nothing is, and nothing was changed since the look before: fifty waiting messages of a megabyte are read all the same, every octet of them - ten thousand that wait for a destination that is away are ten gigabytes a minute")]
        public async Task A_look_at_the_queue_does_not_read_every_message(Int32 Waiting)
        {

            const Int64 Megabyte  = 1024 * 1024;
            var directory         = Directory.CreateTempSubdirectory("smtp-conformance-reading-").FullName;

            try
            {

                var logger       = new CapturingLogger();
                using var queue  = new FileMailQueue(directory, logger);
                var message      = "From: app@client.example\r\nSubject: large\r\n\r\n" + String.Concat(Enumerable.Repeat(new String('x', 62) + "\r\n", (Int32) (Megabyte / 64)));

                for (var i = 0; i < Waiting; i++)
                {
                    var id          = (await new MailSender(queue, logger).SendAsync("app@client.example", [ $"user{i}@away.test" ], message)).Single();
                    var mail        = (await queue.GetByIdAsync(id))!;
                    mail.Status     = QueueItemStatus.Deferred;
                    mail.NextRetry  = DateTimeOffset.UtcNow.AddHours(1);
                    await queue.UpdateAsync(mail);
                }

                Assert.That(await queue.GetDueAsync(), Is.Empty);

                var before  = OctetsRead();
                Assert.That(await queue.GetDueAsync(), Is.Empty);
                var read    = OctetsRead() - before;

                Assert.That((Double) read / Megabyte, Is.LessThan(10), $"megabytes read to find none of {Waiting} messages due");

                // And one that is due meanwhile is found.
                var due        = (await queue.GetWaitingAsync()).First();
                due.NextRetry  = DateTimeOffset.UtcNow.AddSeconds(-1);
                await queue.UpdateAsync(due);

                Assert.That((await queue.GetDueAsync()).Select(mail => mail.Id), Is.EqualTo(new[] { due.Id }));

            }
            finally
            {
                Directory.Delete(directory, recursive: true);
            }

        }

    }

}
