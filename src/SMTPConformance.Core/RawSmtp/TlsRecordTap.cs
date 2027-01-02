namespace SMTPConformance.Core.RawSmtp
{

    /// <summary>
    /// A stream beneath TLS that notes the records the peer sends: their type and length, which
    /// are not encrypted (RFC 5246 §6.2.1, RFC 8446 §5.1). <see cref="System.Net.Security.SslStream"/>
    /// says "end of stream" whether the peer ended TLS with an alert or just closed the connection;
    /// this tells the two apart.
    /// </summary>
    public sealed class TlsRecordTap(Stream Inner) : Stream
    {

        private const Byte Alert            = 21;
        private const Byte ApplicationData  = 23;

        private readonly Byte[] header = new Byte[5];
        private Int32  headerLength;
        private Int32  remaining;
        private Boolean isTls;

        /// <summary>
        /// Type and length of every record that came in since <see cref="Begin"/>.
        /// </summary>
        public List<(Byte Type, Int32 Length)> Records { get; } = [];

        /// <summary>
        /// Whether the last record the peer sent is an alert: of its own type in TLS 1.2, and in
        /// TLS 1.3 application data of 19 octets - level, description and the inner type, and the
        /// tag of 16 octets its common cipher suites have. An empty line of a message is as long, so this
        /// says something only of a peer whose last line was a command or a reply.
        /// </summary>
        public Boolean EndsWithAnAlert
        {
            get
            {
                lock (Records)
                    return Records.Count > 0 &&
                           (Records[^1].Type == Alert || Records[^1] == (ApplicationData, 19));
            }
        }

        /// <summary>
        /// From here on the stream is TLS: what came before was SMTP in cleartext.
        /// </summary>
        public void Begin()
            => isTls = true;

        public override String ToString()
        {
            lock (Records)
                return "TLS records of the peer: " + String.Join(", ", Records.Select(record => $"{record.Type} ({record.Length})"));
        }


        private void Note(ReadOnlySpan<Byte> Octets)
        {

            if (!isTls)
                return;

            lock (Records)
                while (Octets.Length > 0)
                {

                    if (remaining > 0)
                    {
                        var skipped  = Math.Min(remaining, Octets.Length);
                        remaining   -= skipped;
                        Octets       = Octets[skipped..];
                        continue;
                    }

                    header[headerLength++] = Octets[0];
                    Octets                 = Octets[1..];

                    if (headerLength == header.Length)
                    {
                        remaining     = header[3] << 8 | header[4];
                        headerLength  = 0;
                        Records.Add((header[0], remaining));
                    }

                }

        }


        public override async ValueTask<Int32> ReadAsync(Memory<Byte> Buffer, CancellationToken CancellationToken = default)
        {
            var read = await Inner.ReadAsync(Buffer, CancellationToken);
            Note(Buffer.Span[..read]);
            return read;
        }

        public override async Task<Int32> ReadAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => await ReadAsync(Buffer.AsMemory(Offset, Count), CancellationToken);

        public override Int32 Read(Byte[] Buffer, Int32 Offset, Int32 Count)
        {
            var read = Inner.Read(Buffer, Offset, Count);
            Note(Buffer.AsSpan(Offset, read));
            return read;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<Byte> Buffer, CancellationToken CancellationToken = default)
            => Inner.WriteAsync(Buffer, CancellationToken);

        public override Task WriteAsync(Byte[] Buffer, Int32 Offset, Int32 Count, CancellationToken CancellationToken)
            => Inner.WriteAsync(Buffer, Offset, Count, CancellationToken);

        public override void Write(Byte[] Buffer, Int32 Offset, Int32 Count)
            => Inner.Write(Buffer, Offset, Count);

        public override void Flush()                                                => Inner.Flush();
        public override Task FlushAsync(CancellationToken CancellationToken)        => Inner.FlushAsync(CancellationToken);

        public override Boolean CanRead   => true;
        public override Boolean CanWrite  => true;
        public override Boolean CanSeek   => false;
        public override Int64   Length    => throw new NotSupportedException();
        public override Int64   Position  { get => throw new NotSupportedException(); set => throw new NotSupportedException(); }
        public override Int64   Seek(Int64 Offset, SeekOrigin Origin)  => throw new NotSupportedException();
        public override void    SetLength(Int64 Value)                 => throw new NotSupportedException();

        protected override void Dispose(Boolean Disposing)
        {
            if (Disposing)
                Inner.Dispose();
            base.Dispose(Disposing);
        }

    }

}
