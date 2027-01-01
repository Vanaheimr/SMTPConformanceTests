using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §4.5.3.2: the server waits a while for the next command, then gives up. §3.8 lets
    /// it close the connection after such a timeout; saying why first - 421, as §3.8 has it for a
    /// server that must end the session - tells the client the difference between "the server gave
    /// up on me" and "the network broke", which decides whether it retries at once.
    /// </summary>
    [TestFixture]
    public sealed class SessionTimeoutTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { SessionTimeout = TimeSpan.FromSeconds(2) };


        [Test(Description = "RFC 5321 §3.8, §4.5.3.2: an idle session is closed after the timeout, with a 421 first")]
        [Property("Finding", "S-19")]
        public async Task An_idle_session_is_closed_with_421()
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            await client.EhloAsync();

            var reply  = await client.TryReadReplyAsync(TimeSpan.FromSeconds(10));
            var closed = await client.ClosesWithinAsync(TimeSpan.FromSeconds(3));

            Assert.Multiple(() => {
                Assert.That(reply?.Code, Is.EqualTo(421), "a 421 before the close" + Explain(client));
                Assert.That(closed,      Is.True,         "the server closes the connection" + Explain(client));
            });

        }


        [Test(Description = "RFC 5321 §4.5.3.2: the timeout is for an idle client — one that keeps talking is not cut off")]
        public async Task A_client_that_keeps_talking_is_not_timed_out()
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            await client.EhloAsync();

            for (var i = 0; i < 4; i++)
            {
                await Task.Delay(TimeSpan.FromSeconds(1));
                Assert.That((await client.CommandAsync("NOOP")).Code, Is.EqualTo(250), Explain(client));
            }

        }

        #region S-102: a chunk that takes longer than the timeout

        /// <summary>
        /// One message of ten lines, half a second apart: five seconds under a timeout of two.
        /// </summary>
        private async Task<(Int32? Code, String Explanation)> SendSlowly(Boolean Chunked)
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            await client.EhloAsync();
            await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");

            var head  = "From: <sender@client.example>\r\nSubject: slow\r\n\r\n";
            var lines = Enumerable.Range(0, 10).Select(i => $"Line {i} of a message on a slow link.\r\n").ToArray();

            if (Chunked)
                await client.WriteRawAsync($"BDAT {head.Length + lines.Sum(line => line.Length)} LAST\r\n" + head);
            else
            {
                Assert.That((await client.CommandAsync("DATA")).Code, Is.EqualTo(354), Explain(client));
                await client.WriteRawAsync(head);
            }

            foreach (var line in lines)
            {
                await Task.Delay(TimeSpan.FromMilliseconds(500));
                try { await client.WriteRawAsync(line); } catch (IOException) { break; }
            }

            if (!Chunked)
                try { await client.WriteRawAsync(".\r\n"); } catch (IOException) { }

            return ((await client.TryReadReplyAsync(TimeSpan.FromSeconds(10)))?.Code, Explain(client));

        }


        [Test(Description = "RFC 5321 §3.8: \"An SMTP server MUST NOT intentionally close the connection under normal operational circumstances (see Section 7.8) except: [...] After a timeout, as specified in Section 4.5.3.2, occurs waiting for the client to send a command or data\" - while a chunk of a BDAT (RFC 3030 §2) arrives, however slowly, nobody is waiting: the timeout is for the next octets, not for the whole chunk")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "S-102")]
        public async Task A_chunk_that_keeps_arriving_is_not_timed_out()
        {

            var (code, explanation) = await SendSlowly(Chunked: true);

            Assert.That(code, Is.EqualTo(250), explanation);

        }


        [Test(Description = "RFC 5321 §3.8, §4.5.3.2: the same message with DATA is not timed out while it arrives - a guard for S-102")]
        [Property("Finding", "S-102")]
        public async Task A_message_that_keeps_arriving_is_not_timed_out()
        {

            var (code, explanation) = await SendSlowly(Chunked: false);

            Assert.That(code, Is.EqualTo(250), explanation);

        }


        [Test(Description = "RFC 5321 §3.8, §4.5.3.2: a client that stops in the middle of a chunk is waited for no longer than the timeout - a guard for S-102")]
        [Property("Finding", "S-102")]
        public async Task A_chunk_that_stops_arriving_is_timed_out()
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var __ = client;

            await client.EhloAsync();
            await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");
            await client.WriteRawAsync("BDAT 1000 LAST\r\nFrom: <sender@client.example>\r\n");

            var reply  = await client.TryReadReplyAsync(TimeSpan.FromSeconds(10));
            var closed = await client.ClosesWithinAsync(TimeSpan.FromSeconds(3));

            Assert.Multiple(() => {
                Assert.That(reply?.Code ?? 421,  Is.EqualTo(421),  Explain(client));
                Assert.That(closed,              Is.True,          Explain(client));
            });

        }

        #endregion

    }

}
