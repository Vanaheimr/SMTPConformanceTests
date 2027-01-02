using System.Collections.Concurrent;
using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// The order of commands (RFC 5321 §4.1.4, RFC 3030 §2): long sessions of commands in any order,
    /// each reply compared with a model of the session that has nothing of Hermod in it.
    /// </summary>
    [TestFixture]
    public sealed class CommandOrderTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new () {
                   RateLimits = new RateLimitConfig {
                                    AuthFailDelayMs               = 0,
                                    MaxConnectionsPerIpPerMinute  = 100_000,
                                    MaxMessagesPerIpPerHour       = 100_000,
                                    MaxMessagesPerSession         = 100_000,
                                    MaxRcptPerSession             = 100_000,
                                    MaxInvalidCommands            = 100_000
                                }
               };


        private enum Transaction { None, Begun, WithRecipient, InChunks }

        /// <summary>
        /// A session as RFC 5321 §4.1.4 and RFC 3030 §2 have it.
        /// </summary>
        private sealed class Model
        {

            /// <summary>
            /// What a session is made of; what a transaction needs is in it more than once.
            /// </summary>
            public static readonly String[] Commands = [
                "MAIL FROM:<app@client.example>", "MAIL FROM:<app@client.example>", "RCPT TO:<bob@hermod.test>", "RCPT TO:<bob@hermod.test>",
                "EHLO client.example", "HELO client.example", "MAIL FROM:<app@client.example>", "MAIL FROM:<app@client.example",
                "RCPT TO:<bob@hermod.test>", "RCPT TO:<bob@elsewhere.example>", "RCPT TO:<bob@hermod.test", "DATA", "BDAT 6", "BDAT 6 LAST", "BDAT 0 LAST",
                "RSET", "NOOP", "VRFY bob", "XYZZY"
            ];

            private Boolean      greeted;
            private Transaction  transaction;

            public  Int32        Messages    { get; private set; }

            /// <summary>
            /// The codes that are right as the reply to the command; the state follows.
            /// </summary>
            public Int32[] Next(String Command)
            {

                switch (Command.Split(' ')[0])
                {

                    case "EHLO" or "HELO":
                        greeted      = true;
                        transaction  = Transaction.None;
                        return [ 250 ];

                    case "RSET":
                        transaction  = Transaction.None;
                        return [ 250 ];

                    case "NOOP":  return [ 250 ];
                    case "VRFY":  return [ 252 ];
                    case "XYZZY": return [ 500 ];

                    // "If the transaction beginning command argument is not acceptable, a 501 failure
                    // reply MUST be returned and the SMTP server MUST stay in the same state."
                    case "MAIL" when !Command.EndsWith('>'):
                        return greeted && transaction == Transaction.None ? [ 501 ] : [ 501, 503 ];

                    case "MAIL":
                        if (!greeted || transaction != Transaction.None)
                            return [ 503 ];
                        transaction = Transaction.Begun;
                        return [ 250 ];

                    case "RCPT":
                        var wellFormed = Command.EndsWith('>');
                        if (transaction is Transaction.None or Transaction.InChunks)
                            return wellFormed ? [ 503 ] : [ 501, 503 ];
                        if (!wellFormed)
                            return [ 501 ];
                        if (!Command.Contains("hermod.test"))
                            return [ 550 ];
                        transaction = Transaction.WithRecipient;
                        return [ 250 ];

                    // §3.3: "If there was no MAIL, or no RCPT, command, or all such commands were
                    // rejected, the server MAY return a "command out of sequence" (503) or "no valid
                    // recipients" (554) reply".
                    case "DATA":
                        if (transaction != Transaction.WithRecipient)
                            return transaction == Transaction.InChunks ? [ 503 ] : [ 503, 554 ];
                        transaction = Transaction.None;
                        Messages++;
                        return [ 354 ];

                    default:
                        if (transaction is Transaction.None or Transaction.Begun)
                            return [ 503, 554 ];
                        transaction = Command.EndsWith("LAST") ? Transaction.None : Transaction.InChunks;
                        if (transaction == Transaction.None)
                            Messages++;
                        return [ 250 ];

                }

            }

        }

        private const String Text = "Subject: order\r\n\r\ntext\r\n.\r\n";

        /// <summary>
        /// The command as it goes over the wire, a chunk with its octets.
        /// </summary>
        private static String Wire(String Command)
            => Command + "\r\n" + (Command.StartsWith("BDAT 6") ? "QUIT\r\n" : "");


        [TestCase(false)]
        [TestCase(true)]
        [Description("RFC 5321 §4.1.4: \"If the commands in a transaction are out of order to the degree that they cannot be processed by the server, a 503 failure reply MUST be returned and the SMTP server MUST stay in the same state\"; NOOP, VRFY and RSET \"can be used at any time during a session\", and EHLO resets \"exactly as if a RSET command had been issued\" - 600 sessions of 60 commands in any order, one at a time and all of them at once (RFC 2920)")]
        public async Task Every_order_of_commands_is_answered_as_the_model_has_it(Boolean Pipelined)
        {

            var wrong     = new ConcurrentQueue<String>();
            var messages  = 0;
            var before    = Server.Storage.Messages.Count;

            await Parallel.ForEachAsync(Enumerable.Range(1, 600), new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (seed, _) => {

                var random         = new Random(seed);
                var model          = new Model();
                // DATA waits for its reply: the last of its group (RFC 2920 §3.1), and so not in this one.
                var commands       = Enumerable.Range(0, 60).
                                                Select(_ => Model.Commands[random.Next(Model.Commands.Length)]).
                                                Where (command => !Pipelined || command != "DATA").
                                                ToArray();
                var (client, _)    = await Server.ConnectMtaAsync();
                await using var __ = client;

                if (Pipelined)
                    await client.WriteRawAsync(Encoding.ASCII.GetBytes(String.Concat(commands.Select(Wire))));

                for (var i = 0; i < commands.Length; i++)
                {

                    if (!Pipelined)
                        await client.WriteRawAsync(Encoding.ASCII.GetBytes(Wire(commands[i])));

                    var right  = model.Next(commands[i]);
                    var reply  = await client.ReadReplyAsync();

                    if (!right.Contains(reply.Code))
                    {
                        wrong.Enqueue($"session {seed}: {String.Join("; ", commands.Take(i + 1).TakeLast(6))} -> {reply.Code}, not {String.Join(" or ", right)}");
                        return;
                    }

                    if (reply.Code == 354)
                    {
                        await client.WriteRawAsync(Encoding.ASCII.GetBytes(Text));
                        if ((await client.ReadReplyAsync()).Code is not 250 and var code)
                        {
                            wrong.Enqueue($"session {seed}: the message after {String.Join("; ", commands.Take(i + 1).TakeLast(6))} -> {code}");
                            return;
                        }
                    }

                }

                Interlocked.Add(ref messages, model.Messages);

            });

            Assert.That(wrong,                                    Is.Empty, String.Join("\n", wrong.Order().Take(20)));
            Assert.That(messages,                                 Is.GreaterThan(300), "the sessions have messages in them");
            Assert.That(Server.Storage.Messages.Count - before,   Is.EqualTo(messages), "what was accepted is there, and nothing else");

        }

    }

}
