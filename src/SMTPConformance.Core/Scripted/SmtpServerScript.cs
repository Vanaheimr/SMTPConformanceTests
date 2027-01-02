using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Core.Scripted
{

    /// <summary>
    /// One mail transaction as a scripted server saw it.
    /// </summary>
    public sealed class ScriptedTransaction
    {

        public String?          MailFromLine   { get; set; }
        public List<String>     RcptToLines    { get; } = [];

        /// <summary>
        /// Those of the recipients that were taken.
        /// </summary>
        public List<String>     TakenRcptLines { get; } = [];

        /// <summary>
        /// The DATA lines exactly as received — still dot-stuffed, terminator kept apart.
        /// </summary>
        public List<WireLine>   DataLines      { get; } = [];

        /// <summary>
        /// The concatenated BDAT chunks.
        /// </summary>
        public MemoryStream     BdatContent    { get; } = new();

        public Boolean          UsedBdat       { get; set; }

        public Boolean          Tls            { get; set; }

    }


    /// <summary>
    /// How a scripted SCRAM-SHA-256 exchange ends, once the client's proof holds.
    /// </summary>
    public enum ScramEnding
    {

        /// <summary>
        /// RFC 4422 §3, RFC 4954 §4: the server-final-message as a 334 challenge, an empty
        /// response, then 235.
        /// </summary>
        ServerFinalAsChallenge,

        /// <summary>
        /// 235 at once, without the server-final-message: the server never proves it knows the
        /// password.
        /// </summary>
        SuccessWithoutServerFinal,

        /// <summary>
        /// The server-final-message with a ServerSignature that is not the right one; 235 to a
        /// client that answers it with anything but "*".
        /// </summary>
        WrongServerSignature

    }


    /// <summary>
    /// A configurable, well-behaved SMTP server dialogue — the default peer for
    /// client tests. Each property bends one part of it.
    /// </summary>
    /// <remarks>
    /// <para>
    /// End of DATA is recognised strictly: a line consisting of a single "." that
    /// ends in CR LF, after a line that also ended in CR LF. A client that sends
    /// bare LFs therefore never finishes its DATA here and times out — which is the
    /// visible symptom the tests look for, rather than a reinterpretation.
    /// </para>
    /// </remarks>
    public sealed class SmtpServerScript
    {

        public String                   Greeting           { get; init; } = "220 scripted.test ESMTP ready";

        /// <summary>
        /// The extension lines advertised after the EHLO greeting line.
        /// </summary>
        public IReadOnlyList<String>    Extensions         { get; init; } = [ "PIPELINING", "SIZE 10485760", "8BITMIME", "ENHANCEDSTATUSCODES", "SMTPUTF8", "DSN" ];

        /// <summary>
        /// When set, the complete reply to EHLO (lines with codes), instead of the extension list.
        /// </summary>
        public String[]?                EhloReply          { get; init; }

        /// <summary>
        /// When set, the complete reply to an EHLO inside TLS - after STARTTLS -, instead of
        /// EhloReply or the extension list.
        /// </summary>
        public String[]?                EhloReplyInTls     { get; init; }

        /// <summary>
        /// The reply to HELO.
        /// </summary>
        public String                   HeloReply          { get; init; } = "250 scripted.test";

        /// <summary>
        /// Offer STARTTLS with this certificate. Null: STARTTLS is neither advertised nor accepted.
        /// </summary>
        public X509Certificate2?        Certificate        { get; init; }

        /// <summary>
        /// The issuers of <see cref="Certificate"/>, sent along with it in the TLS handshake.
        /// </summary>
        public IReadOnlyList<X509Certificate2> CertificateChain { get; init; } = [];

        /// <summary>
        /// The reply to STARTTLS. The handshake follows only when it starts with "220".
        /// </summary>
        public String                   StartTlsReply      { get; init; } = "220 2.0.0 Ready to start TLS";

        /// <summary>
        /// When set, what the server does after its 220 to STARTTLS instead of the TLS handshake. The
        /// connection is closed when it is done. See <see cref="BrokenHandshake"/>.
        /// </summary>
        public Func<ScriptedSmtpSession, Task>?  InsteadOfHandshake  { get; init; }

        /// <summary>
        /// Mechanisms advertised in the AUTH extension. Empty: no AUTH.
        /// </summary>
        public IReadOnlyList<String>    AuthMechanisms     { get; init; } = [];

        /// <summary>
        /// Advertise AUTH before TLS as well.
        /// </summary>
        public Boolean                  AuthBeforeTls      { get; init; } = false;

        /// <summary>
        /// The reply that ends an AUTH PLAIN, AUTH LOGIN or AUTH CRAM-MD5 exchange.
        /// </summary>
        public String                   AuthReply          { get; init; } = "235 2.7.0 Authentication successful";

        /// <summary>
        /// The mechanisms, in capitals, that are offered and refused all the same, as soon as AUTH
        /// names them, each with its reply ("534 5.7.9 ..." of RFC 4954 §6).
        /// </summary>
        public IReadOnlyDictionary<String, String>  AuthRefusals  { get; init; } = new Dictionary<String, String>();

        /// <summary>
        /// The challenge of AUTH CRAM-MD5, before base64: the one of RFC 2195 §2 by default.
        /// </summary>
        public String                   CramMd5Challenge   { get; init; } = "<1896.697170952@postoffice.reston.mci.net>";

        /// <summary>
        /// The password of the SCRAM-SHA-256 mechanism (RFC 5802, RFC 7677), as the server stores
        /// it: hashed as it is, without normalization. A wrong proof is answered with 535.
        /// </summary>
        public String                   ScramPassword      { get; init; } = "secret";

        /// <summary>
        /// How the SCRAM-SHA-256 exchange ends.
        /// </summary>
        public ScramEnding              ScramEnding        { get; init; } = ScramEnding.ServerFinalAsChallenge;

        /// <summary>
        /// The reply to the client-first-message of SCRAM-SHA-256 instead of the server-first-message:
        /// a challenge that is no base64, say. Its answer is recorded, "*" is 501, anything else 535.
        /// </summary>
        public String?                  ScramFirstChallenge { get; init; }

        /// <summary>
        /// Attributes put before the nonce of the server-first-message, with their comma: the
        /// reserved-mext of RFC 5802 §7, "m=ext", say.
        /// </summary>
        public String?                  ScramServerFirstPrefix { get; init; }

        /// <summary>
        /// Attributes put after the iteration count of the server-first-message, with their comma:
        /// the extensions of RFC 5802 §7.
        /// </summary>
        public String?                  ScramServerFirstSuffix { get; init; }

        /// <summary>
        /// The value of the i= attribute of the server-first-message, as it is written: RFC 5802 §7
        /// has iteration-count = "i=" posit-number, posit-number = %x31-39 *DIGIT. The proof is
        /// checked with the count its digits name - 4096 for "+4096", " 4096" or "04096" as well.
        /// </summary>
        public String                   ScramIterationCount { get; init; } = "4096";

        public String                   MailReply          { get; init; } = "250 2.1.0 Ok";

        /// <summary>
        /// The reply to each RCPT, by the address inside the angle brackets.
        /// </summary>
        public Func<String, String>     RcptReply          { get; init; } = _ => "250 2.1.5 Ok";

        public String                   DataReply          { get; init; } = "354 End data with <CR><LF>.<CR><LF>";

        public String                   EndOfDataReply     { get; init; } = "250 2.0.0 Ok: queued";

        /// <summary>
        /// Close the connection after the message, and say nothing to it.
        /// </summary>
        public Boolean                  HangUpAfterTheMessage  { get; init; }

        /// <summary>
        /// How long the server takes to answer the end of data - delivering the message, as RFC 5321
        /// §4.5.3.2.6 has it, "to a user mailbox".
        /// </summary>
        public TimeSpan                 EndOfDataDelay     { get; init; } = TimeSpan.Zero;

        /// <summary>
        /// The reply to QUIT. The script closes the connection after it.
        /// </summary>
        public String                   QuitReply          { get; init; } = "221 2.0.0 Bye";


        /// <summary>
        /// Every transaction across all sessions, in order of MAIL.
        /// </summary>
        public List<ScriptedTransaction> Transactions      { get; } = [];

        /// <summary>
        /// Every command line across all sessions, with TLS state when it arrived.
        /// </summary>
        public List<(String Line, Boolean Tls)> Commands   { get; } = [];

        /// <summary>
        /// The server name (SNI, RFC 6066 §3) of every TLS handshake across all sessions - empty
        /// for a handshake without one.
        /// </summary>
        public List<String>             ServerNames        { get; } = [];


        private void Record(String line, Boolean tls)
        {
            lock (Commands)
                Commands.Add((line, tls));
        }


        public async Task RunAsync(ScriptedSmtpSession s)
        {

            // An empty greeting means the caller has already sent its own.
            if (Greeting.Length > 0)
                await s.ReplyAsync(Greeting);

            ScriptedTransaction? transaction = null;

            while (true)
            {

                var line = await s.ReadCommandAsync();

                if (line is null || line.Terminator == LineTerminator.EndOfStream)
                    return;

                var text  = line.Utf8;
                Record(text, s.IsTls);

                var space = text.IndexOf(' ');
                var verb  = (space < 0 ? text : text[..space]).ToUpperInvariant();

                switch (verb)
                {

                    case "EHLO":
                        if (EhloReplyInTls is not null && s.IsTls)
                        {
                            await s.ReplyAsync(EhloReplyInTls);
                            break;
                        }
                        if (EhloReply is not null)
                        {
                            await s.ReplyAsync(EhloReply);
                            break;
                        }
                        var lines = new List<String> { "scripted.test Hello" };
                        lines.AddRange(Extensions);
                        if (Certificate is not null && !s.IsTls)
                            lines.Add("STARTTLS");
                        if (AuthMechanisms.Count > 0 && (s.IsTls || AuthBeforeTls))
                            lines.Add("AUTH " + String.Join(' ', AuthMechanisms));
                        await s.ReplyAsync([.. lines.Select((l, i) => (i == lines.Count - 1 ? "250 " : "250-") + l)]);
                        break;

                    case "HELO":
                        await s.ReplyAsync(HeloReply);
                        break;

                    case "STARTTLS":
                        if (Certificate is null)
                        {
                            await s.ReplyAsync("502 5.5.1 STARTTLS not offered");
                            break;
                        }
                        await s.ReplyAsync(StartTlsReply);
                        if (StartTlsReply.StartsWith("220"))
                        {
                            if (InsteadOfHandshake is not null)
                            {
                                await InsteadOfHandshake(s);
                                return;
                            }
                            await s.UpgradeToTlsAsServerAsync(Certificate, CertificateChain);
                            lock (ServerNames)
                                ServerNames.Add(s.Tls?.TargetHostName ?? "");
                            transaction = null;
                        }
                        break;

                    case "AUTH":
                        await HandleAuthAsync(s, text);
                        break;

                    case "MAIL":
                        transaction = new ScriptedTransaction { MailFromLine = text, Tls = s.IsTls };
                        lock (Transactions)
                            Transactions.Add(transaction);
                        await s.ReplyAsync(MailReply);
                        break;

                    case "RCPT":
                        transaction?.RcptToLines.Add(text);
                        var open  = text.IndexOf('<');
                        var close = text.IndexOf('>');
                        var rcptReply = RcptReply(open >= 0 && close > open ? text[(open + 1)..close] : text);
                        if (rcptReply.StartsWith('2'))
                            transaction?.TakenRcptLines.Add(text);
                        await s.ReplyAsync(rcptReply);
                        break;

                    case "DATA":
                        await s.ReplyAsync(DataReply);
                        if (!DataReply.StartsWith('3'))
                            break;
                        var previousEndedInCrLf = true;
                        while (true)
                        {
                            var dataLine = await s.ReadLineAsync(TimeSpan.FromSeconds(30));
                            if (dataLine is null || dataLine.Terminator == LineTerminator.EndOfStream)
                                return;
                            if (previousEndedInCrLf &&
                                dataLine.Terminator == LineTerminator.CRLF &&
                                dataLine.Bytes is [ (Byte) '.' ])
                                break;
                            transaction?.DataLines.Add(dataLine);
                            previousEndedInCrLf = dataLine.Terminator == LineTerminator.CRLF;
                        }
                        if (EndOfDataDelay > TimeSpan.Zero)
                            await Task.Delay(EndOfDataDelay);
                        if (HangUpAfterTheMessage)
                            return;
                        await s.ReplyAsync(EndOfDataReply);
                        break;

                    case "BDAT":
                        var parts = text.Split(' ', StringSplitOptions.RemoveEmptyEntries);
                        var size  = parts.Length > 1 && Int32.TryParse(parts[1], out var n) ? n : -1;
                        if (size < 0)
                        {
                            await s.ReplyAsync("501 5.5.4 Syntax: BDAT size [LAST]");
                            break;
                        }
                        var chunk = await s.ReadExactlyAsync(size, TimeSpan.FromSeconds(30));
                        if (chunk is null)
                            return;
                        if (transaction is not null)
                        {
                            transaction.UsedBdat = true;
                            transaction.BdatContent.Write(chunk);
                        }
                        await s.ReplyAsync(parts.Length > 2 && parts[2].Equals("LAST", StringComparison.OrdinalIgnoreCase)
                                               ? EndOfDataReply
                                               : $"250 2.0.0 {size} octets received");
                        break;

                    case "RSET":
                        transaction = null;
                        await s.ReplyAsync("250 2.0.0 Ok");
                        break;

                    case "NOOP":
                        await s.ReplyAsync("250 2.0.0 Ok");
                        break;

                    case "QUIT":
                        await s.ReplyAsync(QuitReply);
                        return;

                    default:
                        await s.ReplyAsync("500 5.5.2 Command unrecognized");
                        break;

                }

            }

        }


        private async Task HandleAuthAsync(ScriptedSmtpSession s, String text)
        {

            var parts     = text.Split(' ', 3, StringSplitOptions.RemoveEmptyEntries);
            var mechanism = parts.Length > 1 ? parts[1].ToUpperInvariant() : "";

            if (!AuthMechanisms.Contains(mechanism, StringComparer.OrdinalIgnoreCase))
            {
                await s.ReplyAsync("504 5.5.4 Unrecognized authentication type");
                return;
            }

            if (AuthRefusals.TryGetValue(mechanism, out var refusal))
            {
                await s.ReplyAsync(refusal);
                return;
            }

            switch (mechanism)
            {

                case "PLAIN":
                    if (parts.Length < 3)
                    {
                        await s.ReplyAsync("334 ");
                        var response = await s.ReadCommandAsync();
                        if (response is not null)
                            Record(response.Utf8, s.IsTls);
                    }
                    await s.ReplyAsync(AuthReply);
                    break;

                case "LOGIN":
                    await s.ReplyAsync("334 " + Convert.ToBase64String(Encoding.ASCII.GetBytes("Username:")));
                    var user = await s.ReadCommandAsync();
                    if (user is not null)
                        Record(user.Utf8, s.IsTls);
                    await s.ReplyAsync("334 " + Convert.ToBase64String(Encoding.ASCII.GetBytes("Password:")));
                    var password = await s.ReadCommandAsync();
                    if (password is not null)
                        Record(password.Utf8, s.IsTls);
                    await s.ReplyAsync(AuthReply);
                    break;

                case "CRAM-MD5":
                    await s.ReplyAsync("334 " + Convert.ToBase64String(Encoding.ASCII.GetBytes(CramMd5Challenge)));
                    var digest = await s.ReadCommandAsync();
                    if (digest is not null)
                        Record(digest.Utf8, s.IsTls);
                    await s.ReplyAsync(AuthReply);
                    break;

                case "SCRAM-SHA-256":
                    await HandleScramAsync(s, parts.Length > 2 ? parts[2] : null);
                    break;

                default:
                    await s.ReplyAsync("504 5.5.4 Mechanism not scripted");
                    break;

            }

        }


        /// <summary>
        /// SCRAM-SHA-256 as RFC 5802 §5 and §7 have it, salt and nonce new each time, 4096
        /// iterations; the end as <see cref="ScramEnding"/> says.
        /// </summary>
        private async Task HandleScramAsync(ScriptedSmtpSession s, String? InitialResponse)
        {

            static String  B64  (String text) => Convert.ToBase64String(Encoding.UTF8.GetBytes(text));
            static String  Unb64(String text) => Encoding.UTF8.GetString(Convert.FromBase64String(text.Trim()));

            if (InitialResponse is null)
            {
                await s.ReplyAsync("334 ");
                var line = await s.ReadCommandAsync();
                if (line is null)
                    return;
                InitialResponse = line.Utf8;
            }

            Record(InitialResponse, s.IsTls);

            if (ScramFirstChallenge is not null)
            {

                await s.ReplyAsync(ScramFirstChallenge);

                var answer = await s.ReadCommandAsync();
                if (answer is null)
                    return;

                Record(answer.Utf8, s.IsTls);

                await s.ReplyAsync(answer.Utf8 == "*"
                                       ? "501 5.7.0 Authentication cancelled"
                                       : "535 5.7.8 Authentication credentials invalid");
                return;

            }

            // gs2-header up to its second comma, then client-first-message-bare.
            var clientFirst  = Unb64(InitialResponse);
            var gs2End       = clientFirst.IndexOf(',', clientFirst.IndexOf(',') + 1);
            var bare         = clientFirst[(gs2End + 1)..];
            var clientNonce  = bare.Split(',').First(attribute => attribute.StartsWith("r="))[2..];

            var salt         = RandomNumberGenerator.GetBytes(16);
            var serverFirst  = (ScramServerFirstPrefix is null ? "" : ScramServerFirstPrefix + ",") +
                               $"r={clientNonce}{Convert.ToBase64String(RandomNumberGenerator.GetBytes(18))},s={Convert.ToBase64String(salt)},i={ScramIterationCount}" +
                               (ScramServerFirstSuffix is null ? "" : "," + ScramServerFirstSuffix);

            await s.ReplyAsync("334 " + B64(serverFirst));

            var finalLine    = await s.ReadCommandAsync();
            if (finalLine is null)
                return;

            Record(finalLine.Utf8, s.IsTls);

            // RFC 4954 §4: "If the client wishes to cancel an authentication exchange, it issues a
            // line with a single "*"."
            if (finalLine.Utf8 == "*")
            {
                await s.ReplyAsync("501 5.7.0 Authentication cancelled");
                return;
            }

            var clientFinal  = Unb64(finalLine.Utf8);
            var proofAt      = clientFinal.LastIndexOf(",p=", StringComparison.Ordinal);
            var authMessage  = $"{bare},{serverFirst},{clientFinal[..proofAt]}";

            var digits       = new String(ScramIterationCount.Where(Char.IsAsciiDigit).ToArray());
            var iterations   = Int32.TryParse(digits, out var count) && count > 0 ? count : 4096;
            var salted       = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(ScramPassword), salt, iterations, HashAlgorithmName.SHA256, 32);
            var clientKey    = HMACSHA256.HashData(salted, "Client Key"u8);
            var signature    = HMACSHA256.HashData(SHA256.HashData(clientKey), Encoding.UTF8.GetBytes(authMessage));
            var expected     = clientKey.Zip(signature, (a, b) => (Byte) (a ^ b)).ToArray();

            if (!Convert.FromBase64String(clientFinal[(proofAt + 3)..]).SequenceEqual(expected))
            {
                await s.ReplyAsync("535 5.7.8 Authentication credentials invalid");
                return;
            }

            var serverSignature = ScramEnding == ScramEnding.WrongServerSignature
                                      ? RandomNumberGenerator.GetBytes(32)
                                      : HMACSHA256.HashData(HMACSHA256.HashData(salted, "Server Key"u8), Encoding.UTF8.GetBytes(authMessage));

            if (ScramEnding == ScramEnding.SuccessWithoutServerFinal)
            {
                await s.ReplyAsync("235 2.7.0 Authentication successful");
                return;
            }

            await s.ReplyAsync("334 " + B64("v=" + Convert.ToBase64String(serverSignature)));

            var empty = await s.ReadCommandAsync();
            if (empty is null)
                return;

            Record(empty.Utf8, s.IsTls);

            await s.ReplyAsync(empty.Utf8 == "*"
                                   ? "501 5.7.0 Authentication cancelled"
                                   : "235 2.7.0 Authentication successful");

        }

    }

}
