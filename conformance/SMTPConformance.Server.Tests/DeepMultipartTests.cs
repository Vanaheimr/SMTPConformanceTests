using System.Text;

using NUnit.Framework;

using SMTPConformance.Core;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// A message whose multiparts are nested in each other, deeper than anybody writes them: it is
    /// what a stranger sends, and the process that reads it goes on.
    /// </summary>
    [TestFixture]
    public sealed class DeepMultipartTests
    {

        /// <summary>
        /// A message that asks for a read receipt, with a text in so many multiparts.
        /// </summary>
        private static String Message(Int32 Depth)
        {

            var text = new StringBuilder("From: mary@example.net\r\n" +
                                         "To: john@hermod.test\r\n" +
                                         "Subject: Deep\r\n" +
                                         "Message-ID: <deep@example.net>\r\n" +
                                         "Date: Fri, 01 Jan 2027 10:00:00 +0000\r\n" +
                                         "Disposition-Notification-To: mary@example.net\r\n" +
                                         "MIME-Version: 1.0\r\n");

            for (var i = 0; i < Depth; i++)
                text.Append($"Content-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n");

            text.Append("Content-Type: text/plain\r\n\r\nHello.\r\n");

            for (var i = Depth - 1; i >= 0; i--)
                text.Append($"--b{i}--\r\n");

            return text.ToString();

        }


        [TestCase("mail-parse",      5, "parsed: mary@example.net",       TestName = "A message of 5 nested multiparts is read")]
        [TestCase("mail-store",      5, "stored: 1 read receipt(s)",      TestName = "A message of 5 nested multiparts that asks for a read receipt gets it")]
        [TestCase("mail-parse", 20_000, "parsed: mary@example.net",       TestName = "A message of 20000 nested multiparts does not end the process that reads it",   Category = TestCategories.KnownIssue)]
        [TestCase("mail-store", 20_000, "stored: 1 read receipt(s)",      TestName = "A message of 20000 nested multiparts does not end the server that stores it",   Category = TestCategories.KnownIssue)]
        [Description("No requirement names a depth: RFC 2046 §5.1.2 speaks of \"ANY level of inner nesting\", and RFC 5321 §7.8 of attacks \"to make the servers inaccessible to others (i.e., as an application-level denial of service attack)\" - a message a stranger sends must not end the process that reads it. EMail.Parse called itself once per level, and a stack overflow cannot be caught; MimeMessage stops at 32 levels. mail-store is what a server with EnableAutoMdn does with every message that asks for a read receipt. Run in a process of its own, on a 1.5 MiB stack")]
        [Property("Finding", "E-84")]
        [CancelAfter(120_000)]
        public async Task A_deeply_nested_message_does_not_end_the_process(String Command, Int32 Depth, String Expected)
        {

            var file = Path.Combine(Path.GetTempPath(), $"mail-deep-{Guid.NewGuid():N}.eml");

            File.WriteAllText(file, Message(Depth));

            try
            {

                var (exitCode, output) = await IsolatedProcess.RunAsync(TimeSpan.FromSeconds(90), Command, file);

                Assert.Multiple(() => {
                    Assert.That(exitCode, Is.EqualTo(0),                output);
                    Assert.That(output,   Does.StartWith(Expected),     output);
                });

            }
            finally
            {
                File.Delete(file);
            }

        }

    }

}
