using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The server's default store, and a message that is not stored yet, or never will be: a file
    /// of the mailbox is a message, and a whole one.
    /// </summary>
    [TestFixture]
    public sealed class FileStorageWriteTests
    {

        private const String RFC5321_6_1 = "RFC 5321 §6.1: a server that has said 250 to a message \"MUST NOT lose the message for frivolous reasons, such as because the host later crashes\"; §4.2.5: until then the client has it, and sends it again";

        private String directory = "";

        [SetUp]
        public void CreateDirectory()
            => directory = Directory.CreateTempSubdirectory("smtp-store-").FullName;

        [TearDown]
        public void DeleteDirectory()
            => Directory.Delete(directory, recursive: true);

        private static EMailMessage Message(Int32 Number, Int32 Lines)
            => EMailMessage.Parse(Encoding.ASCII.GetBytes(
                   "Return-Path: <mary@example.net>\r\n" +
                   "From: <mary@example.net>\r\n" +
                   "To: <john@example.org>\r\n" +
                   $"Subject: {Number}\r\n" +
                   $"Message-ID: <{Number}@example.net>\r\n" +
                   "Date: Fri, 1 Jan 2027 12:00:00 +0000\r\n" +
                   "\r\n" +
                   String.Concat(Enumerable.Repeat(new String('x', 76) + "\r\n", Lines)) +
                   "the end\r\n"
               ));


        [Test]
        [Category(TestCategories.KnownIssue)]
        [Description(RFC5321_6_1 + " - a message whose storing was broken off, as by a server that is stopped, leaves no file in the mailbox: an empty or a cut one would be a second message beside the one the client sends again")]
        [Property("Finding", "S-99")]
        public async Task A_message_that_was_not_stored_leaves_no_message_behind()
        {

            var storage  = new FileMailStorage(directory, new CapturingLogger());
            using var ct = new CancellationTokenSource();
            ct.Cancel();

            Exception? thrown = null;
            try   { await storage.StoreAsync(Message(1, 10), "mary@example.net", [ "john@example.org" ], ct.Token); }
            catch (Exception e) { thrown = e; }

            Assert.That(thrown, Is.InstanceOf<OperationCanceledException>(), "the store says that it did not store the message");
            Assert.That(Directory.GetFiles(directory).Select(file => $"{Path.GetFileName(file)}: {new FileInfo(file).Length} octets"), Is.Empty);

        }

        [Test]
        [Category(TestCategories.KnownIssue)]
        [Description(RFC5321_6_1 + " - whoever looks into the mailbox while a message is being stored, and whatever is left of it when the host crashes then, finds the message whole or not at all")]
        [Property("Finding", "S-99")]
        public async Task A_message_is_in_the_mailbox_as_a_whole_or_not_at_all()
        {

            var storage   = new FileMailStorage(directory, new CapturingLogger());
            var partial   = new List<String>();
            var messages  = Enumerable.Range(1, 5).Select(number => Message(number, 400_000)).ToArray();
            var length    = messages[0].GetBytes().Length;
            var done      = false;

            var looking   = Task.Run(() => {

                while (!Volatile.Read(ref done))
                    foreach (var file in new DirectoryInfo(directory).GetFiles("*.eml"))
                    {
                        // The length of the directory entry may be older than the file on Windows.
                        file.Refresh();
                        try
                        {
                            using var stream = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
                            if (stream.Length < length)
                                partial.Add($"{file.Name}: {stream.Length} octets");
                        }
                        catch (IOException e)
                        {
                            partial.Add($"{file.Name}: {e.Message}");
                        }
                    }

            });

            foreach (var message in messages)
                await storage.StoreAsync(message, "mary@example.net", [ "john@example.org" ]);

            Volatile.Write(ref done, true);
            await looking;

            Assert.Multiple(() => {
                Assert.That(Directory.GetFiles(directory, "*.eml").Length,  Is.EqualTo(5));
                Assert.That(partial.Distinct().Take(5),                     Is.Empty);
            });

        }

        [Test]
        [Description(RFC5321_6_1 + " - each message has a file of its own, whole, also when two have one Message-ID and come in the same moment (a guard)")]
        [Property("Finding", "S-99")]
        public async Task Messages_stored_at_once_have_a_file_each()
        {

            var storage = new FileMailStorage(directory, new CapturingLogger());

            var paths   = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ => Task.Run(() => storage.StoreAsync(Message(7, 100), "mary@example.net", [ "john@example.org" ]))));

            Assert.Multiple(() => {
                Assert.That(paths.Distinct().Count(),                                                     Is.EqualTo(20));
                Assert.That(Directory.GetFiles(directory).Order(),                                        Is.EqualTo(paths.Order()));
                Assert.That(paths.Select(File.ReadAllText).All(text => text.EndsWith("the end\r\n")),     Is.True);
            });

        }


        #region S-100: the blind copies in the stored message

        private static String HeaderOf(String File)
            => System.IO.File.ReadAllText(File).Split("\r\n\r\n")[0].Replace("\r\n ", " ");

        [TestCase("bcc@example.org",                         Category = TestCategories.KnownIssue, TestName = "A stored message names a blind recipient to nobody else: one")]
        [TestCase("bcc@example.org hidden@example.org",   Category = TestCategories.KnownIssue, TestName = "A stored message names a blind recipient to nobody else: two")]
        [Description("RFC 5321 §7.2: \"Especially when more than one RCPT command is present, and in order to avoid defeating some of the purpose of these mechanisms, SMTP clients and servers SHOULD NOT copy the full set of RCPT command arguments into the header section, either as part of trace header fields or as informational or private-extension header fields\" - a SHOULD NOT. Whoever the message is for reads its header: a file that names a blind recipient names no other one")]
        [Property("Finding", "S-100")]
        public async Task A_stored_message_names_a_blind_recipient_to_nobody_else(String Blind)
        {

            var blind       = Blind.Split(' ');
            var recipients  = blind.Prepend("john@example.org").ToArray();

            await new FileMailStorage(directory, new CapturingLogger()).StoreAsync(Message(1, 1), "mary@example.net", recipients);

            var stored      = Directory.GetFiles(directory).Select(HeaderOf).ToArray();

            Assert.That(stored, Is.Not.Empty);
            Assert.Multiple(() => {
                foreach (var header in stored)
                {
                    // The To of the message names john@example.org to everybody, and is the sender's.
                    var fields = header.Split("\r\n").Where(line => !line.StartsWith("To:")).ToArray();
                    var named  = recipients.Where(recipient => fields.Any(line => line.Contains(recipient))).ToArray();
                    Assert.That(named.Length > 1 && named.Any(blind.Contains), Is.False, header);
                }
            });

        }

        [TestCase("john@example.org",                    TestName = "A stored message says whom it is for: the recipient of its To (a guard)")]
        [TestCase("bcc@example.org",                     TestName = "A stored message says whom it is for: a blind one alone (a guard)")]
        [TestCase("john@example.org bcc@example.org",    TestName = "A stored message says whom it is for: both (a guard)")]
        [Description("No requirement: for a recipient whom no field of the message names, the store's own field is all that says whose mailbox the message belongs in")]
        [Property("Finding", "S-100")]
        public async Task A_stored_message_says_whom_it_is_for(String Recipients)
        {

            await new FileMailStorage(directory, new CapturingLogger()).StoreAsync(Message(1, 1), "mary@example.net", Recipients.Split(' '));

            var stored = Directory.GetFiles(directory).Select(HeaderOf).ToArray();

            Assert.Multiple(() => {
                foreach (var recipient in Recipients.Split(' '))
                    Assert.That(stored.Any(header => header.Split("\r\n").Any(line => line.StartsWith("X-Envelope-To:") && line.Contains(recipient))), Is.True, recipient);
            });

        }

        #endregion

    }

}
