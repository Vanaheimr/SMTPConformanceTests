using System.Security.Cryptography;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Auth.Tests
{

    /// <summary>
    /// The user file the server keeps when it is given no store of its own (<see cref="FileUserStore"/>):
    /// whom the names and passwords in it let in, and what happens to those who sign in while it is
    /// read again.
    /// </summary>
    [TestFixture]
    public sealed class FileUserStoreTests
    {

        #region Setup

        // "jörg" and "pässword" in the two forms Unicode has for them, and a space that SASLprep
        // makes an ordinary one (RFC 4013 §2.1: non-ASCII space characters are mapped to SPACE).
        private const String Composed            = "j\u00F6rg";
        private const String Decomposed          = "jo\u0308rg";
        private const String PasswordComposed    = "p\u00E4ss word";
        private const String PasswordDecomposed  = "pa\u0308ss word";
        private const String PasswordNoBreak     = "p\u00E4ss\u00A0word";

        private String directory = "";

        [SetUp]
        public void MakeTheDirectory()
            => directory = Directory.CreateTempSubdirectory("user-store-").FullName;

        [TearDown]
        public void RemoveTheDirectory()
        {
            try { Directory.Delete(directory, recursive: true); } catch { }
        }

        private String UsersFile(params String[] Lines)
        {
            var path = Path.Combine(directory, "users.txt");
            File.WriteAllLines(path, Lines);
            return path;
        }

        /// <summary>
        /// An account as the template of the file describes it: the name, and the SHA-256 of the
        /// password or the columns <see cref="ScramCredentialGenerator"/> makes.
        /// </summary>
        private static String Account(String Name, String Password, Boolean Scram)
        {

            if (!Scram)
                return $"{Name}:{Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Password)))}:::::";

            var credentials = ScramCredentialGenerator.Generate(Password);

            return $"{Name}::{credentials.SaltBase64}:{credentials.StoredKeyBase64}:{credentials.ServerKeyBase64}:{credentials.Iterations}:";

        }

        private static async Task<SmtpReply> SignInAsync(IUserStore Store, String Name, String Password)
        {

            await using var server  = await HermodSmtpServerFixture.StartAsync(new() { EnableTls = true, UserStore = Store });
            var (client, _)         = await server.ConnectMtaAsync();

            await using (client)
            {

                await client.EhloAsync();
                await client.StartTlsAsync();
                await client.EhloAsync();

                return await client.CommandAsync("AUTH PLAIN " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"\0{Name}\0{Password}")));

            }

        }

        #endregion


        #region S-108: the strings of the file are prepared as well

        [TestCase(Decomposed, PasswordComposed,   true,  Composed,   PasswordComposed,   Category = TestCategories.KnownIssue, TestName = "A name and a password of the user file sign in: the name decomposed in the file, composed by the client")]
        [TestCase(Decomposed, PasswordComposed,   true,  Decomposed, PasswordComposed,   TestName = "A name and a password of the user file sign in: the name decomposed in the file and by the client")]
        [TestCase(Composed,   PasswordComposed,   false, Composed,   PasswordDecomposed, Category = TestCategories.KnownIssue, TestName = "A name and a password of the user file sign in: SHA-256, the password decomposed by the client")]
        [TestCase(Composed,   PasswordComposed,   false, Composed,   PasswordNoBreak,    Category = TestCategories.KnownIssue, TestName = "A name and a password of the user file sign in: SHA-256, the password with a no-break space")]
        [TestCase(Composed,   PasswordComposed,   false, Composed,   PasswordComposed,   TestName = "A name and a password of the user file sign in: SHA-256, both as the file has them")]
        [TestCase(Composed,   PasswordComposed,   true,  Composed,   PasswordDecomposed, TestName = "A name and a password of the user file sign in: SCRAM columns, the password decomposed by the client")]
        [TestCase(Composed,   PasswordComposed,   true,  Decomposed, PasswordNoBreak,    Category = TestCategories.KnownIssue, TestName = "A name and a password of the user file sign in: SCRAM columns, name and password in other forms")]
        [Property("Finding", "S-108")]
        [Description("RFC 4616 §2: \"The presented authentication identity and password strings, as well as the database authentication identity and password strings, are to be prepared before being used in the verification process\", and \"if the output of a non-invertible function (e.g., hash) of the expected string is stored, the string MUST be prepared before input to that function\"; SASLprep is the RECOMMENDED preparation")]
        public async Task A_name_and_a_password_of_the_user_file_sign_in(String NameInFile, String PasswordInFile, Boolean Scram, String Name, String Password)
        {

            var store = new FileUserStore(UsersFile(Account(NameInFile, PasswordInFile, Scram)));
            var reply = await SignInAsync(store, Name, Password);

            Assert.That(reply.Code, Is.EqualTo(235), reply.ToString());

        }


        [TestCase(true)]
        [TestCase(false)]
        [Property("Finding", "S-108")]
        [Description("RFC 4616 §2 (a guard): another password is refused, and one whose preparation \"results in an empty string, verification SHALL fail\"")]
        public async Task Another_password_does_not_sign_in(Boolean Scram)
        {

            var store = new FileUserStore(UsersFile(Account(Composed, PasswordComposed, Scram)));

            Assert.That((await SignInAsync(store, Composed, "password")).Code,  Is.EqualTo(535));
            Assert.That((await SignInAsync(store, Composed, "\u00AD")).Code,    Is.EqualTo(535));

        }

        #endregion

        #region S-109: nobody is unknown while the file is read again

        [Test(Description = "RFC 4954 §6: 535 says that \"the authentication failed due to invalid or insufficient authentication credentials\", and \"the client SHOULD ask the user to supply new credentials\"; what fails \"due to a temporary server failure\" is 454. An account that is in the user file before and after a change of it is never one the server does not know")]
        [Property("Finding", "S-109")]
        [Category(TestCategories.KnownIssue)]
        public async Task An_account_is_known_while_the_user_file_is_read_again()
        {

            // alice is the last of many: as long as the file is read, the accounts are those read so far.
            var others  = Enumerable.Range(0, 50000).Select(i => $"user{i}:{new String('0', 64)}:::::").ToArray();
            var path    = UsersFile([ .. others, Account("alice", "secret", Scram: false) ]);
            var store   = new FileUserStore(path);
            var written = File.GetLastWriteTimeUtc(path);

            Assert.That(await store.ValidatePasswordAsync("alice", "secret"), Is.True, "before the file changes");

            var unknown  = 0;
            var failures = new List<String>();

            for (var change = 1; change <= 10; change++)
            {

                File.SetLastWriteTimeUtc(path, written.AddSeconds(change));

                await Parallel.ForEachAsync(
                          Enumerable.Range(0, 64),
                          new ParallelOptions { MaxDegreeOfParallelism = 8 },
                          async (_, ct) => {
                              try
                              {
                                  if (!await store.ValidatePasswordAsync("alice", "secret", ct))
                                      Interlocked.Increment(ref unknown);
                              }
                              catch (Exception e)
                              {
                                  lock (failures)
                                      failures.Add($"{e.GetType().Name}: {e.Message}");
                              }
                          }
                      );

            }

            Assert.Multiple(() => {
                Assert.That(unknown,                                          Is.Zero,   "times alice's password was wrong, of 640");
                Assert.That(failures.Distinct(),                              Is.Empty,  "of 640");
            });

        }


        [Test(Description = "A guard: an account that is added to the file signs in, and one that is taken out of it does not any more")]
        [Property("Finding", "S-109")]
        public async Task A_change_of_the_user_file_takes_effect()
        {

            var path   = UsersFile(Account("alice", "secret", Scram: false));
            var store  = new FileUserStore(path);

            Assert.That(await store.ValidatePasswordAsync("alice", "secret"), Is.True);

            UsersFile(Account("bob", "secret", Scram: false));
            File.SetLastWriteTimeUtc(path, DateTime.UtcNow.AddSeconds(5));

            Assert.Multiple(async () => {
                Assert.That(await store.ValidatePasswordAsync("bob",   "secret"),  Is.True);
                Assert.That(await store.ValidatePasswordAsync("alice", "secret"),  Is.False);
            });

        }

        #endregion

    }

}
