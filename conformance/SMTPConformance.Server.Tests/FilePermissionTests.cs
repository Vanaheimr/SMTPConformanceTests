using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// Whether the mail the server and the relay keep on disk, and the file with the accounts, can be
    /// read by every user of the machine.
    /// </summary>
    [TestFixture]
    public sealed class FilePermissionTests
    {

        private const String NoRfc = "No RFC says who may read the files of a mail server. RFC 5321 §7.3 speaks of what a server tells others, and RFC 3207 and RFC 8689 protect a message on its way; the mail and the password hashes on the disk are nobody's but the server's";

        private String directory = "";

        [SetUp]
        public void CreateDirectory()
            => directory = Directory.CreateTempSubdirectory("smtp-permissions-").FullName;

        [TearDown]
        public void DeleteDirectory()
            => Directory.Delete(directory, recursive: true);


        /// <summary>
        /// Whether any user of the machine may read the file: on Unix by its mode, on Windows by a right
        /// of Everyone, the authenticated users or the users.
        /// </summary>
        private static Boolean AnybodyMayRead(String Path)
            => OperatingSystem.IsWindows()
                   ? AnybodyMayReadOnWindows(Path)
                   : File.GetUnixFileMode(Path).HasFlag(UnixFileMode.OtherRead);

        [SupportedOSPlatform("windows")]
        private static Boolean AnybodyMayReadOnWindows(String Path)
        {

            var anybody = new[] { WellKnownSidType.WorldSid, WellKnownSidType.AuthenticatedUserSid, WellKnownSidType.BuiltinUsersSid }.
                              Select(type => new SecurityIdentifier(type, null)).
                              ToArray();

            return new FileInfo(Path).GetAccessControl().
                                      GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier)).
                                      Cast<FileSystemAccessRule>().
                                      Any(rule => rule.AccessControlType == AccessControlType.Allow &&
                                                  rule.FileSystemRights.HasFlag(FileSystemRights.ReadData) &&
                                                  anybody.Contains(rule.IdentityReference));

        }

        private static readonly Byte[] Message
            = System.Text.Encoding.ASCII.GetBytes(RawSmtpClientExtensions.Message("mary@example.net", "john@example.org", "private", "nobody else's business"));

        private String[] FilesAnybodyMayRead(out Int32 All)
        {
            var files = Directory.GetFiles(directory, "*", SearchOption.AllDirectories);
            All       = files.Length;
            return [ .. files.Where(AnybodyMayRead).Select(file => $"{Path.GetRelativePath(directory, file)}{(OperatingSystem.IsWindows() ? "" : $" {File.GetUnixFileMode(file)}")}") ];
        }


        [Test(Description = NoRfc + " - a message in the store")]
        [Property("Finding", "L-7")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_message_in_the_store_is_not_for_everybody_to_read()
        {

            await new FileMailStorage(directory, new CapturingLogger()).StoreAsync(EMailMessage.Parse(Message), "mary@example.net", [ "john@example.org" ]);

            Assert.That(FilesAnybodyMayRead(out var all),  Is.Empty);
            Assert.That(all,                               Is.EqualTo(1));

        }


        [Test(Description = NoRfc + " - a message in the queue, waiting, delivered and failed")]
        [Property("Finding", "L-7")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_message_in_the_queue_is_not_for_everybody_to_read()
        {

            using (var queue = new FileMailQueue(directory, new CapturingLogger()))
            {

                var sender = new MailSender(queue, new CapturingLogger());

                foreach (var status in new[] { QueueItemStatus.Deferred, QueueItemStatus.Delivered, QueueItemStatus.Failed })
                {
                    var mail    = (await queue.GetByIdAsync((await sender.SendAsync("mary@example.net", [ "john@example.org" ], Message)).Single()))!;
                    mail.Status = status;
                    await queue.UpdateAsync(mail);
                }

            }

            Assert.That(FilesAnybodyMayRead(out var all),  Is.Empty);
            Assert.That(all,                               Is.EqualTo(3));

        }


        [Test(Description = NoRfc + " - the file the accounts are to be put into, with the hashes of their passwords")]
        [Property("Finding", "L-7")]
        [Category(TestCategories.KnownIssue)]
        public async Task The_file_of_the_accounts_is_not_for_everybody_to_read()
        {

            await new FileUserStore(Path.Combine(directory, "users.txt")).ValidatePasswordAsync("nobody", "nothing");

            Assert.That(FilesAnybodyMayRead(out var all),  Is.Empty);
            Assert.That(all,                               Is.EqualTo(1));

        }

    }

}
