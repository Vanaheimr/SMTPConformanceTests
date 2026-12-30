using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 5321 §4.4 and §6.3: what the server writes on top of a message - the Return-Path line
    /// at final delivery, the Received line of its hop, from what the TCP connection says and not
    /// from what the client claims - and how it stops a message that goes round in circles.
    /// Relaying is open here (no AUTH needed), so that a relayed message is a queued one.
    /// </summary>
    [TestFixture]
    public sealed partial class TraceAndLoopTests : HermodServerTestBase
    {

        protected override HermodSmtpServerFixtureOptions Options
            => new() { RequireAuthForRelay = false };


        #region Helpers

        /// <summary>
        /// A message with the given number of Received fields on top - as many hops as it says it
        /// went through - and a marker in its subject.
        /// </summary>
        private static String MessageWithHops(Int32 Hops, String From, String To, String Marker)
        {

            var trace = new StringBuilder();
            var date  = DateTimeOffset.UtcNow.ToString("ddd, dd MMM yyyy HH:mm:ss +0000", CultureInfo.InvariantCulture);

            for (var hop = Hops; hop > 0; hop--)
                trace.Append($"Received: from hop{hop - 1}.example ([192.0.2.{hop % 250 + 1}])\r\n\tby hop{hop}.example with ESMTP id H{hop};\r\n\t{date}\r\n");

            return trace + RawSmtpClientExtensions.Message(From, To, Marker, "around and around");

        }

        /// <summary>
        /// The header section of a stored message, its fields unfolded, in order.
        /// </summary>
        private static IReadOnlyList<String> Fields(String Raw)
        {

            var end    = Raw.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            var header = end >= 0 ? Raw[..(end + 2)] : Raw;

            return [.. Regex.Split(header, "\r\n(?![ \t])").Where(field => field.Length > 0).Select(field => Regex.Replace(field, "\r\n[ \t]+", " "))];

        }

        private static String Unfolded(StoredMessage Stored, String Name)
            => Fields(Stored.Raw).First(field => field.StartsWith(Name + ":", StringComparison.OrdinalIgnoreCase));

        // RFC 5321 §4.1.2: Domain = sub-domain *("." sub-domain), sub-domain = Let-dig [Ldh-str].
        private const String Domain         = @"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)*";
        private const String AddressLiteral = @"\[[^\[\]\s]+\]";

        // RFC 5321 §4.4: From-domain = "FROM" FWS Extended-Domain; Extended-Domain = Domain /
        // ( Domain FWS "(" TCP-info ")" ) / ( address-literal FWS "(" TCP-info ")" ); TCP-info =
        // address-literal / ( Domain FWS address-literal ) - and then By-domain = CFWS "BY" ...
        [GeneratedRegex(@"^Received:\s+from\s+(?<helo>" + Domain + "|" + AddressLiteral + @")\s+\((?:(?<name>" + Domain + @")\s+)?(?<literal>" + AddressLiteral + @")\)\s+by\s", RegexOptions.IgnoreCase)]
        private static partial Regex FromDomain();

        #endregion


        #region S-28: loops

        [Test(Description = "RFC 5321 §6.3: \"servers MUST contain provisions for detecting and stopping trivial loops\"; counting Received fields \"has proven to be an effective\" method, with \"a large rejection threshold, normally at least 100\" - a message that has been through 150 hops is refused, with X.4.6 \"Routing loop detected\" (RFC 3463 §3.5)")]
        [Property("Finding", "S-28")]
        public async Task A_message_with_150_Received_fields_is_refused()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.EnvelopeAsync("sender@client.example", "alice@hermod.test");
            var (_, final) = await client.DataAsync(MessageWithHops(150, "sender@client.example", "alice@hermod.test", marker));

            await Task.Delay(300);

            Assert.Multiple(() => {
                Assert.That(final?.Class,        Is.EqualTo(5),       Explain(client));
                Assert.That(final?.EnhancedCode, Is.EqualTo("5.4.6"), Explain(client));
                Assert.That(Server.Storage.Messages.Where(stored => stored.Raw.Contains(marker)), Is.Empty, "the looping message is not delivered");
            });

        }


        [Test(Description = "RFC 5321 §6.3: a relay that does not stop a loop sends the message on and on - the message with 150 Received fields for another domain is not queued for relay")]
        [Property("Finding", "S-28")]
        public async Task A_message_with_150_Received_fields_is_not_relayed()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            var (_, rcpts) = await client.EnvelopeAsync("sender@client.example", "bob@elsewhere.example");
            Assume.That(rcpts[0].Code, Is.EqualTo(250), Explain(client));

            var (_, final) = await client.DataAsync(MessageWithHops(150, "sender@client.example", "bob@elsewhere.example", marker));

            Assert.Multiple(() => {
                Assert.That(final?.Class, Is.EqualTo(5), Explain(client));
                Assert.That(Server.Queue.Queued.Where(mail => mail.MessageContent.Contains(marker)), Is.Empty, "the looping message is not relayed");
            });

        }


        [Test(Description = "RFC 5321 §6.3: \"a large rejection threshold, normally at least 100 Received entries\" - a message that has been through 50 hops is delivered and relayed as any other")]
        public async Task A_message_with_50_Received_fields_is_delivered_and_relayed()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.EnvelopeAsync("sender@client.example", "alice@hermod.test", "bob@elsewhere.example");
            var (_, final) = await client.DataAsync(MessageWithHops(50, "sender@client.example", "alice@hermod.test", marker));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.Multiple(() => {
                Assert.That(final?.Code, Is.EqualTo(250), Explain(client));
                Assert.That(stored,      Is.Not.Null,     Explain(client));
                Assert.That(Server.Queue.Queued.Where(mail => mail.MessageContent.Contains(marker)), Is.Not.Empty, Explain(client));
            });

        }

        #endregion


        #region S-29: Return-Path

        [Test(Description = "RFC 5321 §4.4: \"When the delivery SMTP server makes the \"final delivery\" of a message, it inserts a return-path line at the beginning of the mail data. This use of return-path is required; mail systems MUST support it\" - Return-path-line = \"Return-Path:\" FWS Reverse-path, the first line of the stored message")]
        [Property("Finding", "S-29")]
        public async Task A_delivered_message_begins_with_the_Return_Path()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.SendMailAsync("sender@client.example", "alice@hermod.test",
                                       RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));
            Assert.That(stored!.Raw, Does.StartWith("Return-Path: <sender@client.example>\r\n"), Explain(client));

        }


        [Test(Description = "RFC 5321 §4.4: Return-path-line = \"Return-Path:\" FWS Reverse-path, Reverse-path = Path / \"<>\" - a bounce, sent with the null reverse-path, is delivered with \"Return-Path: <>\"")]
        [Property("Finding", "S-29")]
        public async Task A_delivered_bounce_begins_with_an_empty_Return_Path()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.CommandAsync("MAIL FROM:<>");
            await client.CommandAsync("RCPT TO:<alice@hermod.test>");
            await client.DataAsync(RawSmtpClientExtensions.Message("mailer-daemon@client.example", "alice@hermod.test", marker, "returned"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));
            Assert.That(stored!.Raw, Does.StartWith("Return-Path: <>\r\n"), Explain(client));

        }


        [Test(Description = "RFC 5321 §4.4: \"exactly one return path SHOULD be present when the message is delivered\"; \"SMTP servers making final delivery MAY remove Return-path header fields before adding their own\" - a Return-Path the client wrote into the message is not what the mailbox reads as where bounces go")]
        [Property("Finding", "S-29")]
        public async Task A_Return_Path_in_the_message_is_not_the_one_delivered()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.SendMailAsync("sender@client.example", "alice@hermod.test",
                                       "Return-Path: <forged@evil.example>\r\n" +
                                       RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));

            var returnPaths = Fields(stored!.Raw).Where(field => field.StartsWith("Return-Path:", StringComparison.OrdinalIgnoreCase)).ToArray();

            Assert.That(returnPaths, Is.EqualTo(new[] { "Return-Path: <sender@client.example>" }), stored.Raw);

        }


        [Test(Description = "RFC 8098 §2.3: the delivering MTA inserts Original-Recipient \"at the beginning of the message (along with the Return-Path header field)\"; RFC 5321 §4.4: the Return-Path line is the first - also for the copy that carries an Original-Recipient")]
        [Property("Finding", "S-29")]
        public async Task A_copy_with_an_Original_Recipient_begins_with_the_Return_Path()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.CommandAsync("MAIL FROM:<sender@client.example>");
            await client.CommandAsync("RCPT TO:<alice@hermod.test> ORCPT=rfc822;team@hermod.test");
            await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "team@hermod.test", marker, "hello"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));
            Assert.Multiple(() => {
                Assert.That(stored!.Raw,               Does.StartWith("Return-Path: <sender@client.example>\r\n"), Explain(client));
                Assert.That(Fields(stored.Raw).Take(3), Has.Some.StartsWith("Original-Recipient: rfc822;team@hermod.test"), stored.Raw);
            });

        }


        [Test(Description = "RFC 5321 §4.4: the Return-Path line marks final delivery, \"the message has left the SMTP environment\"; a message relayed on goes on with its envelope - no Return-Path is added to it")]
        public async Task A_relayed_message_gets_no_Return_Path()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.SendMailAsync("sender@client.example", "bob@elsewhere.example",
                                       RawSmtpClientExtensions.Message("sender@client.example", "bob@elsewhere.example", marker, "hello"));

            var relayed = Server.Queue.Queued.SingleOrDefault(mail => mail.MessageContent.Contains(marker));

            Assert.That(relayed, Is.Not.Null, Explain(client));
            Assert.That(Fields(relayed!.MessageContent).Where(field => field.StartsWith("Return-Path:", StringComparison.OrdinalIgnoreCase)), Is.Empty, relayed.MessageContent);

        }

        #endregion


        #region S-30: the Received line says what the connection says

        public static IEnumerable<TestCaseData> ClaimsInEhlo()
        {

            TestCaseData Case(String Ehlo, String Name)
                => new TestCaseData(Ehlo).SetName($"Received from a client that says \"EHLO {Name}\"")
                                         .SetProperty("Finding", "S-30");

            yield return Case("client.example (mail.trusted.example [203.0.113.5])", "client.example (mail.trusted.example [203.0.113.5])");
            yield return Case("mail.trusted.example by mx.trusted.example",         "mail.trusted.example by mx.trusted.example");
            yield return Case("client.example; Mon, 1 Jan 2001 00:00:00 +0000",     "client.example; Mon, 1 Jan 2001 ...");

        }

        [TestCaseSource(nameof(ClaimsInEhlo))]
        [Description("RFC 5321 §4.4: TCP-info is \"Information derived by server from TCP connection not client EHLO\"; Extended-Domain = Domain / ( Domain FWS \"(\" TCP-info \")\" ) / ( address-literal FWS \"(\" TCP-info \")\" ) - an EHLO argument that is no Domain is refused (§4.1.4: \"501, 500, 502, or 550 failure replies MUST be returned as appropriate\"), or kept out of the Received line, whose TCP-info names the client's address")]
        public async Task The_Received_line_names_the_address_of_the_connection(String Ehlo)
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var _ = client;

            var ehlo = await client.CommandAsync("EHLO " + Ehlo);

            if (ehlo.Class == 5)
                return;     // refused: there is no Received line to forge

            var marker = Marker();
            await client.SendMailAsync("sender@client.example", "alice@hermod.test",
                                       RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));

            var received = Unfolded(stored!, "Received");
            var match    = FromDomain().Match(received);

            Assert.Multiple(() => {
                Assert.That(match.Success,                  Is.True,                 "From-domain = \"FROM\" FWS Extended-Domain, then BY: " + received);
                Assert.That(match.Groups["literal"].Value,  Is.EqualTo("[127.0.0.1]"), "TCP-info: " + received);
            });

        }


        [Test(Description = "RFC 5321 §4.4: Extended-Domain = address-literal FWS \"(\" TCP-info \")\" - a client that greets with its address literal is in the Received line with it, and with the address of the connection")]
        public async Task The_Received_line_takes_an_address_literal_from_EHLO()
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var _ = client;

            await client.CommandAsync("EHLO [127.0.0.1]");

            var marker = Marker();
            await client.SendMailAsync("sender@client.example", "alice@hermod.test",
                                       RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));

            var received = Unfolded(stored!, "Received");
            var match    = FromDomain().Match(received);

            Assert.Multiple(() => {
                Assert.That(match.Success,                 Is.True,                    received);
                Assert.That(match.Groups["helo"].Value,    Is.EqualTo("[127.0.0.1]"),  received);
                Assert.That(match.Groups["literal"].Value, Is.EqualTo("[127.0.0.1]"),  received);
            });

        }

        #endregion


        #region S-82: an EHLO argument that is no address literal (RFC 5321 §4.1.3, §4.4)

        // RFC 5321 §4.1.3: IPv4-address-literal = Snum 3("."  Snum), Snum = 1*3DIGIT "representing
        // a decimal integer value in the range 0 through 255"; IPv6-address-literal = "IPv6:"
        // IPv6-addr; General-address-literal = Standardized-tag ":" 1*dcontent, and the
        // Standardized-tag "MUST be specified in a Standards-Track RFC and registered with IANA" -
        // none is but "IPv6".
        private static IEnumerable<TestCaseData> NoAddressLiterals()
        {

            TestCaseData Case(String Ehlo, String Why)
                => new TestCaseData(Ehlo).SetName($"Received from a client that says \"EHLO {Ehlo}\" ({Why})")
                                         .SetProperty("Finding", "S-82");

            yield return Case("[999.1.1.1]",        "a Snum above 255");
            yield return Case("[1.2.3]",            "three Snum");
            yield return Case("[1.2.3.4.5]",        "five Snum");
            yield return Case("[foo]",              "no Snum, no tag");
            yield return Case("[IPv6:1::2::3]",     "two \"::\"");
            yield return Case("[IPv6:gggg::1]",     "no IPv6-hex");
            yield return Case("[IPv6:1.2.3.4]",     "an IPv4 address after \"IPv6:\"");
            yield return Case("[X-tag:something]",  "a tag nobody registered");

        }

        private static IEnumerable<TestCaseData> AddressLiterals()
        {

            TestCaseData Case(String Ehlo)
                => new TestCaseData(Ehlo).SetName($"Received from a client that says \"EHLO {Ehlo}\"")
                                         .SetProperty("Finding", "S-82");

            yield return Case("[192.0.2.1]");
            yield return Case("[IPv6:2001:db8::1]");
            yield return Case("[IPv6:::ffff:192.0.2.1]");

        }

        /// <summary>
        /// Greets with the given EHLO and sends a message; returns the reply to the EHLO and the
        /// Received field of the message stored - null when the EHLO was refused.
        /// </summary>
        private async Task<(SmtpReply Ehlo, String? Received, String Transcript)> ReceivedAfterEhloAsync(String Ehlo)
        {

            var (client, _) = await Server.ConnectMtaAsync();
            await using var _ = client;

            var ehlo = await client.CommandAsync("EHLO " + Ehlo);

            if (ehlo.Class == 5)
                return (ehlo, null, client.Transcript.ToString());

            var marker = Marker();
            await client.SendMailAsync("sender@client.example", "alice@hermod.test",
                                       RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));

            return (ehlo, Unfolded(stored!, "Received"), client.Transcript.ToString());

        }


        [TestCaseSource(nameof(NoAddressLiterals))]
        [Description("RFC 5321 §4.4: From-domain = \"FROM\" FWS Extended-Domain, Extended-Domain = Domain / ( Domain FWS \"(\" TCP-info \")\" ) / ( address-literal FWS \"(\" TCP-info \")\" ); §4.1.3 has the grammar of an address-literal - an EHLO argument in brackets that is none is refused (§4.1.4: \"501, 500, 502, or 550 failure replies MUST be returned as appropriate\"), or kept out of the Received field's From-domain, as a name that is no Domain is")]
        public async Task An_EHLO_argument_that_is_no_address_literal_is_no_From_domain(String Ehlo)
        {

            var (ehlo, received, transcript) = await ReceivedAfterEhloAsync(Ehlo);

            if (received is null)
                return;     // refused: there is no Received field to write it into

            var match = FromDomain().Match(received);

            Assert.That(match.Success ? match.Groups["helo"].Value : null, Is.Not.EqualTo(Ehlo),
                        $"the EHLO was answered {ehlo.Code}, and the Received field has it as its From-domain: {received}\n{transcript}");

        }


        [TestCaseSource(nameof(AddressLiterals))]
        [Description("RFC 5321 §4.1.3, §4.4: an EHLO argument that is an address literal is the From-domain of the Received field - a guard of S-82")]
        public async Task An_EHLO_argument_that_is_an_address_literal_is_the_From_domain(String Ehlo)
        {

            var (ehlo, received, transcript) = await ReceivedAfterEhloAsync(Ehlo);

            Assert.That(ehlo.Code, Is.EqualTo(250), transcript);

            var match = FromDomain().Match(received!);

            Assert.Multiple(() => {
                Assert.That(match.Success,                  Is.True,                    received);
                Assert.That(match.Groups["helo"].Value,     Is.EqualTo(Ehlo),           received);
                Assert.That(match.Groups["literal"].Value,  Is.EqualTo("[127.0.0.1]"),  received);
            });

        }

        #endregion


        #region S-46: the WITH of an SMTPUTF8 transaction (RFC 6531 §3.7.3)

        /// <summary>
        /// One message to alice with the given MAIL parameters; the topmost Received field, unfolded.
        /// </summary>
        private async Task<(String? Received, String Explanation)> ReceivedFor(String MailParameters)
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            var mail  = await client.CommandAsync($"MAIL FROM:<sender@client.example>{MailParameters}");
            var rcpt  = await client.CommandAsync("RCPT TO:<alice@hermod.test>");
            Assume.That(mail.Code, Is.EqualTo(250), Explain(client));
            Assume.That(rcpt.Code, Is.EqualTo(250), Explain(client));

            var (_, final) = await client.DataAsync(RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello"));
            Assume.That(final?.Code, Is.EqualTo(250), Explain(client));

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            return (stored is null ? null : Unfolded(stored, "Received"), Explain(client));

        }

        [Test(Description = "RFC 6531 §3.7.3: \"The protocol value of the 'WITH' clause when this extension is used is one of the SMTPUTF8 values specified in the \"IANA Considerations\" section of this document\" - UTF8SMTP, UTF8SMTPA, UTF8SMTPS, UTF8SMTPSA (§4.3)")]
        [Property("Finding", "S-46")]
        public async Task An_SMTPUTF8_transaction_is_received_with_UTF8SMTP()
        {

            var (received, explanation) = await ReceivedFor(" SMTPUTF8");

            Assert.That(received, Does.Match(@"\swith\s+UTF8SMTP(\s|;)"), received + explanation);

        }

        [Test(Description = "RFC 3848 §1: a transaction without SMTPUTF8 after EHLO is received \"with ESMTP\" - a guard")]
        [Property("Finding", "S-46")]
        public async Task A_transaction_without_SMTPUTF8_is_received_with_ESMTP()
        {

            var (received, explanation) = await ReceivedFor("");

            Assert.That(received, Does.Match(@"\swith\s+ESMTP(\s|;)"), received + explanation);

        }

        #endregion


        #region S-91: a message that begins with a folded line does not continue the server's own field

        // RFC 5321 §4.4: Time-stamp-line = "Received:" FWS Stamp <CRLF>, Stamp = From-domain By-domain
        // Opt-info [CFWS] ";" FWS date-time - one ";", the date-time after it, and no more.
        [GeneratedRegex(@"^Received:\s+from\s[^;]*\sby\s[^;]*;\s+(?:[A-Z][a-z]{2},\s+)?\d{1,2}\s+[A-Z][a-z]{2}\s+\d{4}\s+\d{2}:\d{2}(?::\d{2})?\s+[+-]\d{4}\s*$", RegexOptions.IgnoreCase)]
        private static partial Regex TimeStampLine();

        private static IEnumerable<TestCaseData> MessagesThatBeginWithAFoldedLine()
        {

            static TestCaseData Case(String Name, String FirstLine, String RcptTo)
                => new TestCaseData(FirstLine, RcptTo).SetName($"The Received line is the server's own above a message that begins with a folded line: {Name}")
                                                      .SetProperty("Finding", "S-91");

            yield return Case("a clause of its own, delivered",  " by mx.trusted.example (all is well)",   "alice@hermod.test");
            yield return Case("a clause of its own, relayed",    " by mx.trusted.example (all is well)",   "bob@elsewhere.example");
            yield return Case("a tab and a second date",         "\t; Mon, 1 Jan 2001 00:00:00 +0000",     "alice@hermod.test");

        }

        [TestCaseSource(nameof(MessagesThatBeginWithAFoldedLine))]
        [Description("RFC 5321 §4.4: \"When an SMTP server receives a message for delivery or further processing, it MUST insert trace (\"time stamp\" or \"Received\") information at the beginning of the message content\" - \"This line MUST be structured as follows\": Stamp = From-domain By-domain Opt-info [CFWS] \";\" FWS date-time; RFC 5322 §2.2.3: a line that begins with white space continues the field above it - a message whose first line does is refused, or it goes on below a Received line that is the server's alone")]
        public async Task The_Received_line_is_not_continued_by_the_message(String FirstLine, String RcptTo)
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker = Marker();

            await client.EnvelopeAsync("sender@client.example", RcptTo);
            var (_, end) = await client.DataAsync(FirstLine + "\r\n" + RawSmtpClientExtensions.Message("sender@client.example", RcptTo, marker, "hello"));

            if (end?.Class == 5)
                return;     // refused: nothing goes on

            var raw = (await Server.Storage.WaitForMarkerAsync(marker, TimeSpan.FromSeconds(1)))?.Raw
                          ?? Server.Queue.Queued.SingleOrDefault(mail => mail.MessageContent.Contains(marker))?.MessageContent;

            Assert.That(raw, Is.Not.Null, Explain(client));

            var received = Fields(raw!).First(field => field.StartsWith("Received:", StringComparison.OrdinalIgnoreCase));

            Assert.That(received, Does.Match(TimeStampLine().ToString()).IgnoreCase, "the server's own Received line, unfolded; the message:\r\n" + raw);

        }


        [Test(Description = "RFC 5322 §2.2.3: \"Each header field should be treated in its unfolded form\" - a message whose first field is folded begins with that field's name: it is delivered as it came, below the server's own Received line (a guard for S-91)")]
        [Property("Finding", "S-91")]
        public async Task A_message_that_begins_with_a_folded_field_is_delivered_as_it_came()
        {

            await using var client = await Server.ConnectAndEhloAsync();
            var marker  = Marker();
            var message = "Comments: one\r\n two\r\n\tthree\r\n" + RawSmtpClientExtensions.Message("sender@client.example", "alice@hermod.test", marker, "hello");

            await client.SendMailAsync("sender@client.example", "alice@hermod.test", message);

            var stored = await Server.Storage.WaitForMarkerAsync(marker);

            Assert.That(stored, Is.Not.Null, Explain(client));
            Assert.That(Unfolded(stored!, "Received"),  Does.Match(TimeStampLine().ToString()).IgnoreCase,  stored!.Raw);
            Assert.That(stored.Raw,                     Does.Contain("\r\n" + message.TrimEnd()),            "the message, as it came");

        }

        #endregion

    }

}
