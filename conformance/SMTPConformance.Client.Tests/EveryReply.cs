using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// What a server answers to a message for three recipients, and what follows from it (RFC 5321
    /// §3.3, §4.2.1): every combination of an acceptance, a refusal for now and one for good, for
    /// MAIL, for each RCPT, for DATA and for the message.
    /// </summary>
    internal sealed record EveryReply(Int32 Mail, Int32[] Rcpt, Int32 Data, Int32 End)
    {

        public static readonly String[] Recipients = [ "one@outbound.test", "two@outbound.test", "three@outbound.test" ];

        private static readonly Int32[] Codes = [ 250, 450, 550 ];

        public static IEnumerable<EveryReply> All(Boolean WithData)
        {

            foreach (var mail in Codes)
                foreach (var one in Codes)
                    foreach (var two in Codes)
                        foreach (var three in Codes)
                            foreach (var data in WithData ? new[] { 354, 451, 554 } : [ 354 ])
                                foreach (var end in new[] { 250, 452, 554 })
                                    if (mail == 250 || (one == 250 && two == 250 && three == 250 && data == 354 && end == 250))
                                        yield return new EveryReply(mail, [ one, two, three ], data, end);

        }

        public SmtpServerScript Script(String[] Extensions)
            => new () {
                   Extensions      = Extensions,
                   MailReply       = Mail == 250 ? "250 2.1.0 Ok" : $"{Mail} {Mail / 100}.1.0 not from you",
                   RcptReply       = to => { var code = Rcpt[Array.IndexOf(Recipients, to)]; return $"{code} {code / 100}.1.1 about {to}"; },
                   DataReply       = Data == 354 ? "354 go ahead" : $"{Data} {Data / 100}.3.0 no data now",
                   EndOfDataReply  = End == 250 ? "250 2.0.0 queued" : $"{End} {End / 100}.6.0 not this message"
               };

        /// <summary>
        /// The code that decides about each recipient.
        /// </summary>
        public Int32[] Decisive
            => [ .. Rcpt.Select(code => Mail != 250 ? Mail : code != 250 ? code : Data != 354 ? Data : End) ];

        /// <summary>
        /// Whether the text of the message may go to the server: only after a recipient was accepted,
        /// and a 354 (RFC 5321 §3.3).
        /// </summary>
        public Boolean HasData
            => Mail == 250 && Rcpt.Contains(250) && Data == 354;

        public override String ToString()
            => $"MAIL {Mail}, RCPT {String.Join("/", Rcpt)}, DATA {Data}, end {End}";

    }

}
