using System.Globalization;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod;
using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;
using org.GraphDefined.Vanaheimr.Hermod.TLS;

using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 5321 §4.5.3.2: the timers of the submission client - one for a command and its reply,
    /// one for each buffer of the message.
    /// </summary>
    public sealed partial class SubmissionClientTests
    {

        private static SMTPSubmissionClient ClientWithTimers(ScriptedSmtpServer Server, TimeSpan Timer, TimeSpan? EndOfData = null)

            => new (DomainName.Parse("127.0.0.1"),
                    IPPort.Parse(Server.Port),
                    LocalDomain:                 "client.example",
                    UseTLS:                      TLSUsage.NoTLS,
                    RemoteCertificateValidator:  (_, _, _, _, _) => TLSValidationResult.Success(),
                    ConnectionTimeout:           TimeSpan.FromSeconds(3),
                    CommandTimeout:              Timer,
                    DataTerminationTimeout:      EndOfData ?? Timer);


        #region C-33: a reply that comes in pieces

        // A timer of 2 seconds, and a reply that takes 8: a piece every half a second.
        [TestCase(ReplyTo.Connection, false,  TestName = "The_timer_of_the_client_is_for_the_command(the greeting, a line at a time)")]
        [TestCase(ReplyTo.Ehlo,       false,  TestName = "The_timer_of_the_client_is_for_the_command(EHLO, a line at a time)")]
        [TestCase(ReplyTo.Mail,       false,  TestName = "The_timer_of_the_client_is_for_the_command(MAIL, a line at a time)")]
        [TestCase(ReplyTo.Mail,       true,   TestName = "The_timer_of_the_client_is_for_the_command(MAIL, an octet at a time)")]
        [TestCase(ReplyTo.EndOfData,  false,  TestName = "The_timer_of_the_client_is_for_the_command(the end of data, a line at a time)")]
        [Description("RFC 5321 §4.5.3.2: \"An SMTP client MUST provide a timeout mechanism. It MUST use per-command timeouts rather than somehow trying to time the entire mail transaction\" - and \"To implement this, a timer is set for each SMTP command and for each buffer of the data transfer\". A server that has not completed its reply when the timer of the command is over has not answered in time, however many pieces of the reply have come")]
        [Property("Finding", "C-33")]
        public async Task The_timer_of_the_client_is_for_the_command(ReplyTo Slow, Boolean Octets)
        {

            var script = new SlowReplyScript { Slow = Slow, Octets = Octets };
            await using var server = ScriptedSmtpServer.Start(script.RunAsync);
            using var client = ClientWithTimers(server, TimeSpan.FromSeconds(2));

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);

            Assert.That(result, Is.EqualTo(MailSentStatus.Timeout), "a reply that took 8 s, a timer of 2 s" + Explain(server));

        }


        [TestCase(ReplyTo.Ehlo,       false,  TestName = "The_client_reads_a_reply_that_comes_in_pieces_in_time(EHLO, a line at a time)")]
        [TestCase(ReplyTo.Mail,       true,   TestName = "The_client_reads_a_reply_that_comes_in_pieces_in_time(MAIL, an octet at a time)")]
        [TestCase(ReplyTo.EndOfData,  false,  TestName = "The_client_reads_a_reply_that_comes_in_pieces_in_time(the end of data, a line at a time)")]
        [Description("RFC 5321 §4.2.1: a reply may have several lines - complete before the timer is over, it is the reply, in however many pieces it came (a guard for C-33)")]
        [Property("Finding", "C-33")]
        public async Task The_client_reads_a_reply_that_comes_in_pieces_in_time(ReplyTo Slow, Boolean Octets)
        {

            var script = new SlowReplyScript { Slow = Slow, Octets = Octets, Pause = TimeSpan.FromMilliseconds(50) };
            await using var server = ScriptedSmtpServer.Start(script.RunAsync);
            using var client = ClientWithTimers(server, TimeSpan.FromSeconds(20));

            var result = await client.Send(Message("hello"), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(result,           Is.EqualTo(MailSentStatus.ok),  Explain(server));
                Assert.That(script.Messages,  Is.EqualTo(1),                  Explain(server));
            });

        }

        #endregion


        #region C-34: a message that takes longer than the timer of a command

        /// <summary>
        /// A server that reads the message - by BDAT with CHUNKING, by DATA without - a buffer at a
        /// time, with a pause before each of them; with no pause at all, it stops reading, and keeps
        /// the connection until the client has given up.
        /// </summary>
        private sealed class SlowReader(Boolean Chunking, TimeSpan? Pause)
        {

            public Int32    BufferSize  { get; } = 128 * 1024;
            public Int64    Octets      { get; private set; }
            public Boolean  Complete    { get; private set; }
            public String?  Command     { get; private set; }

            private readonly TaskCompletionSource givenUp = new (TaskCreationOptions.RunContinuationsAsynchronously);

            /// <summary>
            /// The client has given up: a server that only keeps the connection may close it.
            /// </summary>
            public void GivenUp()
                => givenUp.TrySetResult();

            public async Task RunAsync(ScriptedSmtpSession Session)
            {

                await Session.ReplyAsync("220 scripted.test ESMTP ready");

                var size = 0;

                while (await Session.ReadCommandAsync() is { } line && line.Terminator != Core.RawSmtp.LineTerminator.EndOfStream)
                {

                    var words = line.Utf8.Split(' ');

                    switch (words[0].ToUpperInvariant())
                    {

                        case "EHLO":
                            await Session.ReplyAsync([ "250-scripted.test", .. (String[]) (Chunking ? [ "250-CHUNKING" ] : []), "250 SIZE 104857600" ]);
                            break;

                        // RFC 1870 §6: the size of the message, its end or doubled dots not counted.
                        case "MAIL":
                            size = Int32.Parse(words.First(word => word.StartsWith("SIZE=", StringComparison.Ordinal))[5..], CultureInfo.InvariantCulture);
                            await Session.ReplyAsync("250 2.1.0 Ok");
                            break;

                        case "DATA":
                        case "BDAT":
                            Command = words[0];
                            if (words[0] == "DATA")
                                await Session.ReplyAsync("354 End data with <CR><LF>.<CR><LF>");
                            if (Pause is null)
                            {
                                // Not for a time that only has to be longer than the timer: on a
                                // machine that is busy the server was the first to end it.
                                await Task.WhenAny(givenUp.Task, Task.Delay(TimeSpan.FromMinutes(3)));
                                return;
                            }
                            while (Octets < size)
                            {
                                await Task.Delay(Pause.Value);
                                var buffer = await Session.ReadExactlyAsync((Int32) Math.Min(BufferSize, size - Octets), TimeSpan.FromSeconds(30));
                                if (buffer is null)
                                    return;
                                Octets += buffer.Length;
                            }
                            if (words[0] == "DATA" && (await Session.ReadLineAsync())?.Utf8 != ".")
                                return;
                            Complete = true;
                            await Session.ReplyAsync("250 2.0.0 Ok: queued");
                            break;

                        case "QUIT":
                            await Session.ReplyAsync("221 2.0.0 Bye");
                            return;

                        default:
                            await Session.ReplyAsync("250 2.0.0 Ok");
                            break;

                    }

                }

            }

        }

        /// <summary>
        /// A message of 36 MiB: more than what the socket buffers of both sides hold.
        /// </summary>
        private static EMailEnvelop LargeMessage()
            => Message([.. Enumerable.Repeat(new String('x', 894), 36 * 1024 * 1024 / 896)]);


        // A buffer of 128 KiB every 40 ms or a little more: some 12 seconds for the message, and a
        // timer of 3 - which no single buffer comes near - and of 10 for the reply to all of it, which
        // what the socket buffers still hold when the last buffer is sent does not take. A message in
        // one write is given up on after 3 seconds on Linux, where the write waits for the server, and
        // after 10 on Windows, where all of it is buffered at once.
        [TestCase(true,   TestName = "A_large_message_may_take_longer_than_the_timer_of_a_command(BDAT)")]
        [TestCase(false,  TestName = "A_large_message_may_take_longer_than_the_timer_of_a_command(DATA)")]
        [Description("RFC 5321 §4.5.3.2: \"a timer is set for each SMTP command and for each buffer of the data transfer. The latter means that the overall timeout is inherently proportional to the size of the message\"; §4.5.3.2.5: the timer of a data block is \"while awaiting the completion of each TCP SEND call transmitting a chunk of data\". A server that keeps taking the message, slowly, gets all of it")]
        [Property("Finding", "C-34")]
        public async Task A_large_message_may_take_longer_than_the_timer_of_a_command(Boolean Chunking)
        {

            var script = new SlowReader(Chunking, TimeSpan.FromMilliseconds(40));
            await using var server = ScriptedSmtpServer.Start(script.RunAsync);
            using var client = ClientWithTimers(server, TimeSpan.FromSeconds(3), TimeSpan.FromSeconds(10));

            var result = await client.Send(LargeMessage(), NumberOfRetries: 0);

            Assert.Multiple(() => {
                Assert.That(script.Command,   Is.EqualTo(Chunking ? "BDAT" : "DATA"));
                Assert.That(result,           Is.EqualTo(MailSentStatus.ok),  $"{script.Octets} octets were read");
                Assert.That(script.Complete,  Is.True,                        $"{script.Octets} octets were read");
            });

        }


        [TestCase(true,   TestName = "A_server_that_stops_taking_the_message_is_given_up_on(BDAT)")]
        [TestCase(false,  TestName = "A_server_that_stops_taking_the_message_is_given_up_on(DATA)")]
        [Description("RFC 5321 §4.5.3.2: \"a timer is set [...] for each buffer of the data transfer\" - a server that takes nothing more has the client give up when that timer is over (a guard for C-34)")]
        [Property("Finding", "C-34")]
        public async Task A_server_that_stops_taking_the_message_is_given_up_on(Boolean Chunking)
        {

            var script = new SlowReader(Chunking, null);
            await using var server = ScriptedSmtpServer.Start(script.RunAsync);
            using var client = ClientWithTimers(server, TimeSpan.FromSeconds(3));

            var result = await client.Send(LargeMessage(), NumberOfRetries: 0);
            script.GivenUp();

            Assert.That(result, Is.EqualTo(MailSentStatus.Timeout));

        }

        #endregion

    }

}
