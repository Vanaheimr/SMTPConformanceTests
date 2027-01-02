using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// How much memory the server needs for one message.
    /// </summary>
    [TestFixture]
    [NonParallelizable]
    public sealed class MessageMemoryTests
    {

        private const String Head = "From: <news@author.test>\r\nTo: <alice@hermod.test>\r\nDate: Fri, 27 Nov 2026 10:00:00 +0000\r\nMessage-ID: <1@author.test>\r\n";

        /// <summary>
        /// Send a message of this header and body; the reply to it, and the most memory that was
        /// held meanwhile - what the test itself needs for the message, twice its size, included.
        /// </summary>
        private static async Task<(SmtpReply Reply, Int64 MostHeld)> Send(String Fields, String Body)
        {

            await using var server  = await HermodSmtpServerFixture.StartAsync(new() { MaxMessageSize = 32 * 1024 * 1024 });
            var (client, _)         = await server.ConnectMtaAsync();

            await using (client)
            {

                await client.EhloAsync();
                await client.CommandAsync("MAIL FROM:<news@author.test>");
                await client.CommandAsync("RCPT TO:<alice@hermod.test>");
                await client.CommandAsync("DATA");

                var before  = GC.GetTotalMemory(forceFullCollection: true);
                var most    = 0L;

                await client.WriteRawAsync(Head + Fields + "\r\n" + Body + ".\r\n");

                var reply   = client.ReadReplyAsync(TimeSpan.FromSeconds(60));

                while (!reply.IsCompleted)
                {
                    most = Math.Max(most, GC.GetTotalMemory(forceFullCollection: true) - before);
                    await Task.Delay(50);
                }

                return (await reply, most);

            }

        }


        [TestCase(700_000, Category = TestCategories.KnownIssue)]
        [Property("Finding", "L-10")]
        [Description("No RFC has a limit on the number of header fields, and none asks for one. 700,000 fields of six octets are a message of 4 MB, and more than 200 MB in the memory of the server: one of the 25 MB it takes by default is more than a gigabyte, from a client that is not signed in")]
        public async Task A_message_of_very_many_header_fields_does_not_take_the_memory_of_the_server(Int32 Fields)
        {

            var (reply, most) = await Send(String.Concat(Enumerable.Repeat("a: b\r\n", Fields)), "x\r\n");

            Assert.Multiple(() => {
                Assert.That(reply.Code / 100,  Is.EqualTo(2).Or.EqualTo(5),  reply.ToString());
                Assert.That(most / 1048576,    Is.LessThan(100),             "megabytes held for 4 MB");
            });

        }


        [TestCase(2_000)]
        [Property("Finding", "L-10")]
        [Description("A guard for L-10: a message of 2,000 header fields - more than anybody has - is taken, and so is a large one of few")]
        public async Task A_message_of_many_header_fields_is_taken(Int32 Fields)
        {

            var (many,  _) = await Send(String.Concat(Enumerable.Repeat("X-Note: a field of a mailing list, or of a filter\r\n", Fields)), "x\r\n");
            var (large, _) = await Send("", String.Concat(Enumerable.Repeat(new String('x', 70) + "\r\n", 60_000)));

            Assert.Multiple(() => {
                Assert.That(many.Code,   Is.EqualTo(250),  many.ToString());
                Assert.That(large.Code,  Is.EqualTo(250),  large.ToString());
            });

        }


        [TestCase(true,   Category = TestCategories.KnownIssue, TestName = "A chunk that was given up does not stay in memory: one that was taken, and RSET")]
        [TestCase(false,                                        TestName = "A chunk that was given up does not stay in memory: one that was refused")]
        [Property("Finding", "L-11")]
        [Description("RFC 3030 §2: RSET, \"when issued after the first BDAT and before the BDAT LAST, clears all segments sent during that transaction and resets the session\" - what was sent is forgotten, but the memory it was in stays with the session, which no RFC speaks of: a client that sends 20 MB, says RSET and NOOP now and then, has 32 MB of the server for as long as it likes, and so in every connection it is allowed. A chunk without a recipient is refused and read to its end, and was never kept: the guard, and what the test itself holds")]
        public async Task A_chunk_that_was_given_up_does_not_stay_in_memory(Boolean Taken)
        {

            await using var server  = await HermodSmtpServerFixture.StartAsync(new() { MaxMessageSize = 32 * 1024 * 1024 });
            var (client, _)         = await server.ConnectMtaAsync();

            await using (client)
            {

                await client.EhloAsync();
                await client.CommandAsync("NOOP");

                var before  = GC.GetTotalMemory(forceFullCollection: true);

                await client.CommandAsync("MAIL FROM:<news@author.test>");
                if (Taken)
                    await client.CommandAsync("RCPT TO:<alice@hermod.test>");

                Assert.That(await SendChunk(client, 20 * 1024 * 1024),  Is.EqualTo(Taken ? 250 : 503));
                Assert.That((await client.CommandAsync("RSET")).Code,   Is.EqualTo(250));
                Assert.That((await client.CommandAsync("NOOP")).Code,   Is.EqualTo(250));

                var held    = GC.GetTotalMemory(forceFullCollection: true) - before;

                Assert.That(held / 1048576, Is.LessThan(10), "megabytes held by a session that has no transaction");

            }

        }

        private static async Task<Int32> SendChunk(RawSmtpClient Client, Int32 Size)
        {
            await Client.WriteRawAsync($"BDAT {Size}\r\n");
            var block = new Byte[64 * 1024];
            Array.Fill(block, (Byte) 'x');
            for (var sent = 0; sent < Size; sent += block.Length)
                await Client.WriteRawAsync(block);
            return (await Client.ReadReplyAsync(TimeSpan.FromSeconds(30))).Code;
        }

    }

}
