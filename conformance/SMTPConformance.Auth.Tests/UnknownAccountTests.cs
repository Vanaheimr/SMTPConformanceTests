using System.Diagnostics;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;

namespace SMTPConformance.Auth.Tests
{

    /// <summary>
    /// Whether somebody without a password can find out which accounts there are.
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public sealed class UnknownAccountTests
    {

        private const String NoOracle = "RFC 5802 §7, of its errors: a server \"may substitute the real reason with \"other-error\"\", and the server here goes on with made-up keys for a name it does not know - so that nobody learns that. ";

        private String directory = "";

        [SetUp]
        public void CreateDirectory()
            => directory = Directory.CreateTempSubdirectory("unknown-accounts-").FullName;

        [TearDown]
        public void DeleteDirectory()
        {
            try { Directory.Delete(directory, recursive: true); } catch { }
        }

        /// <summary>
        /// A user file with the accounts alice and bob, their keys made with this many iterations.
        /// </summary>
        private FileUserStore Store(Int32 Iterations)
        {

            var path = Path.Combine(directory, "users.txt");

            File.WriteAllLines(path, new[] { "alice", "bob" }.Select(name => {
                var keys = ScramCredentialGenerator.Generate("correct horse", Iterations);
                return $"{name}::{keys.SaltBase64}:{keys.StoredKeyBase64}:{keys.ServerKeyBase64}:{keys.Iterations}:";
            }));

            return new FileUserStore(path);

        }

        private static async Task<String> ServerFirst(FileUserStore Store, String Name)
        {

            await using var server  = await HermodSmtpServerFixture.StartAsync(new() { EnableTls = true, UserStore = Store });
            var (client, _)         = await server.ConnectMtaAsync();

            await using (client)
            {
                await client.EhloAsync();
                await client.StartTlsAsync();
                await client.EhloAsync();
                var reply = await client.CommandAsync("AUTH SCRAM-SHA-256 " + Convert.ToBase64String(Encoding.UTF8.GetBytes($"n,,n={Name},r=fyko+d2lbbFgONRv9qkxdawL")));
                Assert.That(reply.Code, Is.EqualTo(334), reply.ToString());
                return Encoding.UTF8.GetString(Convert.FromBase64String(reply.Lines[0]));
            }

        }


        [TestCase( 4_096)]
        [TestCase(20_000, Category = TestCategories.KnownIssue)]
        [Property("Finding", "S-122")]
        [Description(NoOracle + "RFC 7677 §4: the \"hash iteration-count announced by a server SHOULD be at least 4096\" - a server whose accounts have more, and that says i=4096 for the names without one, says which those are")]
        public async Task SCRAM_says_the_same_iteration_count_for_a_name_without_an_account(Int32 Iterations)
        {

            var store = Store(Iterations);

            Assert.That((await ServerFirst(store, "nobody")).Split(",i=")[1], Is.EqualTo((await ServerFirst(store, "alice")).Split(",i=")[1]));

        }


        [Test(Description = NoOracle + "With PLAIN and LOGIN the time says it: for an account the password is hashed, and for a name without one nothing is - the reply comes at once")]
        [Property("Finding", "S-122")]
        [Category(TestCategories.KnownIssue)]
        public async Task A_wrong_password_takes_as_long_without_an_account()
        {

            var store = Store(200_000);

            async Task<TimeSpan> Fastest(String Name)
            {
                var fastest = TimeSpan.MaxValue;
                for (var i = 0; i < 7; i++)
                {
                    var clock = Stopwatch.StartNew();
                    Assert.That(await store.ValidatePasswordAsync(Name, "wrong"), Is.False);
                    if (clock.Elapsed < fastest)
                        fastest = clock.Elapsed;
                }
                return fastest;
            }

            await Fastest("alice");

            var with     = await Fastest("alice");
            var without  = await Fastest("nobody");

            Assert.That(without.TotalMilliseconds, Is.GreaterThan(with.TotalMilliseconds / 2), $"{with.TotalMilliseconds:0.0} ms for an account");

        }


        [Test(Description = "The guard for S-122: the password of an account is right, and no other is - nor is any for a name without one")]
        [Property("Finding", "S-122")]
        public async Task Only_the_password_of_the_account_is_right()
        {

            var store = Store(20_000);

            Assert.Multiple(async () => {
                Assert.That(await store.ValidatePasswordAsync("alice",   "correct horse"),  Is.True);
                Assert.That(await store.ValidatePasswordAsync("alice",   "wrong"),          Is.False);
                Assert.That(await store.ValidatePasswordAsync("nobody",  "correct horse"),  Is.False);
                Assert.That(await store.ValidatePasswordAsync("nobody",  ""),               Is.False);
            });

        }

    }

}
