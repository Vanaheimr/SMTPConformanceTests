namespace SMTPConformance.Core.Scripted
{

    /// <summary>
    /// The replies of a session, by what they answer.
    /// </summary>
    public enum ReplyTo
    {
        Connection,
        Ehlo,
        Mail,
        Rcpt,
        Data,
        EndOfData
    }


    /// <summary>
    /// A server that takes a message by DATA and gives one of its replies in pieces, with a pause
    /// before each of them: a client that starts its timer again with whatever it reads waits for
    /// all of it, one whose timer is for the command (RFC 5321 §4.5.3.2) does not.
    /// </summary>
    public sealed class SlowReplyScript
    {

        /// <summary>
        /// The reply that comes in pieces.
        /// </summary>
        public required ReplyTo   Slow       { get; init; }

        /// <summary>
        /// The pieces are the octets of a one-line reply; otherwise the lines of a longer one.
        /// </summary>
        public          Boolean   Octets     { get; init; }

        /// <summary>
        /// How many pieces come before the last one.
        /// </summary>
        public          Int32     Pieces     { get; init; } = 16;

        /// <summary>
        /// The pause before each piece.
        /// </summary>
        public          TimeSpan  Pause      { get; init; } = TimeSpan.FromMilliseconds(500);

        /// <summary>
        /// The messages that ended with their CRLF.CRLF.
        /// </summary>
        public          Int32     Messages   { get; private set; }

        /// <summary>
        /// The commands the client sent, in order.
        /// </summary>
        public          List<String>  Commands  { get; } = [];


        private async Task ReplyAsync(ScriptedSmtpSession Session, ReplyTo To, String Code, String Text)
        {

            if (To != Slow)
            {
                await Session.ReplyAsync($"{Code} {Text}");
                return;
            }

            if (Octets)
            {
                foreach (var octet in $"{Code} ".PadRight(Pieces, 'x') + "\r\n")
                {
                    await Task.Delay(Pause);
                    await Session.WriteRawAsync(octet.ToString());
                }
                return;
            }

            for (var i = 0; i < Pieces; i++)
            {
                await Task.Delay(Pause);
                await Session.ReplyAsync($"{Code}-{Text}");
            }

            await Session.ReplyAsync($"{Code} {Text}");

        }


        public async Task RunAsync(ScriptedSmtpSession Session)
        {

            await ReplyAsync(Session, ReplyTo.Connection, "220", "scripted.test ESMTP ready");

            while (await Session.ReadCommandAsync() is { } line && line.Terminator != RawSmtp.LineTerminator.EndOfStream)
            {

                var command = line.Utf8;

                lock (Commands)
                    Commands.Add(command);

                switch (command.Split(' ', ':')[0].ToUpperInvariant())
                {

                    case "EHLO":
                        await ReplyAsync(Session, ReplyTo.Ehlo, "250", "scripted.test");
                        break;

                    case "MAIL":
                        await ReplyAsync(Session, ReplyTo.Mail, "250", "2.1.0 Ok");
                        break;

                    case "RCPT":
                        await ReplyAsync(Session, ReplyTo.Rcpt, "250", "2.1.5 Ok");
                        break;

                    case "DATA":
                        await ReplyAsync(Session, ReplyTo.Data, "354", "End data with <CR><LF>.<CR><LF>");
                        while (true)
                        {
                            var data = await Session.ReadLineAsync(TimeSpan.FromSeconds(30));
                            if (data is null || data.Terminator == RawSmtp.LineTerminator.EndOfStream)
                                return;
                            if (data.Bytes is [ (Byte) '.' ])
                                break;
                        }
                        Messages++;
                        await ReplyAsync(Session, ReplyTo.EndOfData, "250", "2.0.0 Ok: queued");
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

}
