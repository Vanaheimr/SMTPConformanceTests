using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP.Server;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// Sessions of commands in no order at all, against a model of what RFC 5321 §4.1.4 and RFC 3030
    /// §2 say of the order of commands: the code of every reply, and the messages that arrive.
    /// </summary>
    [TestFixture]
    public sealed class RandomSessionTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() {
                   RateLimits = new RateLimitConfig {
                                    MaxInvalidCommands            = 10000,
                                    MaxMessagesPerSession         = 10000,
                                    MaxRcptPerSession             = 10000,
                                    MaxMessagesPerIpPerHour       = 100000,
                                    MaxConnectionsPerIpPerMinute  = 10000
                                }
               };


        #region (class) Model

        /// <summary>
        /// What a session is in, and the reply to the next command.
        /// </summary>
        private sealed class Model
        {

            private Boolean greeted, mail, chunks;
            private Int32   recipients;

            public Int32 Messages { get; private set; }

            private Int32[] Reset(params Int32[] Codes)
            {
                mail = chunks = false;
                recipients    = 0;
                return Codes;
            }

            /// <summary>
            /// The codes a command may be answered with, one list per reply.
            /// </summary>
            public Int32[][] Replies(String Command)
            {

                switch (Command.Split(' ', '\r')[0])
                {

                    case "EHLO" or "HELO":
                        greeted = true;
                        return [ Reset(250) ];

                    case "MAIL":
                        // "MAIL [...] MUST NOT be sent if a mail transaction is already open"
                        if (!greeted || mail)
                            return [ [ 503 ] ];
                        mail = true;
                        return [ [ 250 ] ];

                    case "RCPT":
                        if (!mail || chunks)
                            return [ [ 503 ] ];
                        if (!Command.Contains("@hermod.test"))
                            return [ [ 550, 530, 554 ] ];
                        recipients++;
                        return [ [ 250 ] ];

                    case "DATA":
                        // §3.3: no MAIL or RCPT, or none accepted: "503 [...] or 554"
                        if (recipients == 0 || chunks)
                            return [ [ 503, 554 ] ];
                        Messages++;
                        return [ [ 354 ], Reset(250) ];

                    case "BDAT":
                        if (recipients == 0)
                            return [ [ 503, 554 ] ];
                        chunks = true;
                        if (!Command.Contains("LAST"))
                            return [ [ 250 ] ];
                        Messages++;
                        return [ Reset(250) ];

                    case "RSET":  return [ Reset(250) ];
                    case "NOOP":  return [ [ 250 ] ];
                    case "VRFY":  return [ [ 252 ] ];
                    case "XYZZY": return [ [ 500 ] ];

                    default:      throw new ArgumentException(Command);

                }

            }

        }

        #endregion

        private static readonly String[] Commands = [
            "EHLO client.example", "HELO client.example",
            "MAIL FROM:<app@client.example>", "MAIL FROM:<app@client.example>", "MAIL FROM:<>",
            "RCPT TO:<alice@hermod.test>", "RCPT TO:<alice@hermod.test>", "RCPT TO:<bob@hermod.test>", "RCPT TO:<you@elsewhere.test>",
            "DATA", "DATA",
            "BDAT 9\r\nRSET: 1\r\n", "BDAT 9\r\nQUIT: 1\r\n", "BDAT 0 LAST", "BDAT 9 LAST\r\nDATA: 1\r\n",
            "RSET", "NOOP", "VRFY alice", "XYZZY"
        ];

        private const String Content = "From: app@client.example\r\nSubject: a random session\r\nDate: Sat, 02 Jan 2027 12:00:00 +0000\r\nMessage-ID: <1@client.example>\r\n\r\nQUIT\r\n..\r\n.\r\n";


        [TestCase(false, TestName = "A session of commands in no order is answered as the order of commands has it")]
        [TestCase(true,  TestName = "A session of commands in no order is answered as the order of commands has it, sent at once")]
        [Description("RFC 5321 §4.1.4, §3.3, RFC 3030 §2, RFC 2920 §3.2: a command out of order is 503, one in order is carried out, a chunk that is refused is no command, and the replies come in the order of the commands")]
        public async Task Commands_in_no_order(Boolean Pipelined)
        {

            var wrong = new List<String>();

            await Parallel.ForEachAsync(Enumerable.Range(1, 60), new ParallelOptions { MaxDegreeOfParallelism = 8 }, async (seed, _) => {

                var random    = new Random(seed);
                var model     = new Model();
                var commands  = Enumerable.Range(0, 60).Select(_ => Commands[random.Next(Commands.Length)]).ToArray();
                var expected  = commands.Select(command => (Command: command, Replies: model.Replies(command))).ToArray();

                var (client, greeting) = await RawSmtpClient.ConnectAndGreetAsync(Server.Host, Server.MtaPort);
                await using var __ = client;

                static String OnTheWire(String Command, Int32[][] Replies)
                    => (Command.EndsWith("\r\n") ? Command : Command + "\r\n") + (Replies.Length == 2 ? Content : "");

                if (Pipelined)
                    await client.WriteRawAsync(String.Concat(expected.Select(step => OnTheWire(step.Command, step.Replies))));

                foreach (var (command, replies) in expected)
                {

                    if (!Pipelined)
                        await client.WriteRawAsync(OnTheWire(command, replies));

                    foreach (var codes in replies)
                    {
                        var reply = await client.ReadReplyAsync();
                        if (!codes.Contains(reply.Code))
                            lock (wrong)
                            {
                                wrong.Add($"session {seed}, {command.Trim()}: {reply.Code}, not {String.Join(" or ", codes)}");
                                return;
                            }
                    }

                }

                lock (sessions)
                    sessions.Add(model.Messages);

            });

            Assert.Multiple(() => {
                Assert.That(wrong, Is.Empty);
                Assert.That(Server.Storage.Messages.Count, Is.EqualTo(sessions.Sum()));
            });

        }

        private readonly List<Int32> sessions = [];

    }

}
