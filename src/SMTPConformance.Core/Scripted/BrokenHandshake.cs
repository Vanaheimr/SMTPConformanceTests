namespace SMTPConformance.Core.Scripted
{

    /// <summary>
    /// How a server that offers STARTTLS, and answers it with 220, fails the TLS handshake.
    /// </summary>
    public enum BrokenHandshake
    {

        /// <summary>
        /// It says nothing: the ClientHello is never answered, the connection stays open.
        /// </summary>
        Silent,

        /// <summary>
        /// It begins a TLS record and sends the octets of it one by one, half a second apart.
        /// </summary>
        Trickle,

        /// <summary>
        /// It answers the ClientHello with a fatal alert, handshake_failure (RFC 8446 §6.2): no
        /// protocol version or cipher suite the two have in common.
        /// </summary>
        Alert,

        /// <summary>
        /// It answers the ClientHello with a line of SMTP.
        /// </summary>
        NoTls,

        /// <summary>
        /// It closes the connection when the ClientHello has come.
        /// </summary>
        Closed

    }


    /// <summary>
    /// What a server does instead of the TLS handshake (<see cref="SmtpServerScript.InsteadOfHandshake"/>).
    /// </summary>
    public static class BrokenHandshakes
    {

        /// <summary>
        /// How long a server that does not finish the handshake stays: longer than any test waits.
        /// </summary>
        private static readonly TimeSpan Stays = TimeSpan.FromSeconds(60);


        public static Func<ScriptedSmtpSession, Task> Of(BrokenHandshake How)

            => async session => {

                   // The header of a TLS record, and as much of the ClientHello as it announces.
                   var header = await session.ReadExactlyAsync(5, TimeSpan.FromSeconds(10));
                   if (header is null)
                       return;

                   await session.ReadExactlyAsync((header[3] << 8) | header[4], TimeSpan.FromSeconds(10));

                   switch (How)
                   {

                       case BrokenHandshake.Silent:
                           await session.ClosesWithinAsync(Stays);
                           break;

                       case BrokenHandshake.Trickle:
                           // A handshake record of 1024 octets: a ServerHello of 1020, by its header.
                           await session.WriteRawAsync([ 0x16, 0x03, 0x03, 0x04, 0x00, 0x02, 0x00, 0x03, 0xFC, 0x03, 0x03 ]);
                           for (var i = 0; i < 2 * Stays.TotalSeconds; i++)
                           {
                               await Task.Delay(TimeSpan.FromMilliseconds(500));
                               await session.WriteRawAsync([ 0x42 ]);
                           }
                           break;

                       case BrokenHandshake.Alert:
                           await session.WriteRawAsync([ 0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28 ]);
                           await session.ClosesWithinAsync(TimeSpan.FromSeconds(5));
                           break;

                       case BrokenHandshake.NoTls:
                           await session.ReplyAsync("454 4.7.0 TLS not available due to temporary reason");
                           await session.ClosesWithinAsync(TimeSpan.FromSeconds(5));
                           break;

                       case BrokenHandshake.Closed:
                           break;

                   }

               };

    }

}
