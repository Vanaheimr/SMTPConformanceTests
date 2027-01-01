using System.Text.RegularExpressions;

using NUnit.Framework;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;

namespace SMTPConformance.Server.Tests
{

    /// <summary>
    /// RFC 6409: what the server owes a message it takes as the Message Submission Agent - from a
    /// client signed in on the submission port, with no application of its own to hand it to -
    /// before it relays or delivers it. §8: "Any message forwarded or delivered by the MSA MUST
    /// conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]"; §4.2: "The MSA MUST ensure
    /// that all domains in the SMTP envelope are fully qualified"; §8.3: "The MSA SHOULD add or
    /// replace the 'Message-ID' field, if it lacks it". RFC 5321 §6.4 lets "one used as the target
    /// of SMTP as an initial posting (message submission) protocol" add a message-id and a date and
    /// correct addresses to FQDN format - and says "These changes MUST NOT be applied by an SMTP
    /// server that provides an intermediate relay function".
    /// </summary>
    [TestFixture]
    public sealed class SubmissionMessageTests : HermodServerTestBase
    {

        #region Setup

        protected override HermodSmtpServerFixtureOptions Options
            => new() { EnableTls = true };

        private const String Date       = "Date: Thu, 26 Nov 2026 10:00:00 +0000\r\n";
        private const String From       = "From: <alice@hermod.test>\r\n";

        /// <summary>
        /// What became of one submission: the replies, and the message as the server relays it (the
        /// queue) or delivers it (the store) - null when it refused it.
        /// </summary>
        private sealed record Outcome(Int32 Mail, Int32 Rcpt, Int32 EndOfData, String? Message, String? EnvelopeFrom, IReadOnlyList<String> EnvelopeTo, String Explanation)
        {

            /// <summary>
            /// The server said no, for good, at one of the steps - which RFC 6409 lets it do.
            /// </summary>
            public Boolean Refused
                => Mail / 100 == 5 || Rcpt / 100 == 5 || EndOfData / 100 == 5;

        }

        private async Task<Outcome> SubmitAsync(String Header, String MailFrom = "alice@hermod.test", String RcptTo = "bob@remote.example", Boolean SignedIn = true)
        {

            var marker = Marker();

            RawSmtpClient client;
            if (SignedIn)
                client = await Server.ConnectSignedInAsync();
            else
                client = await Server.ConnectAndEhloAsync();

            await using var _client = client;

            var mail = await client.CommandAsync($"MAIL FROM:<{MailFrom}>");
            if (mail.Code != 250)
                return new Outcome(mail.Code, 0, 0, null, null, [], Explain(client));

            var rcpt = await client.CommandAsync($"RCPT TO:<{RcptTo}>");
            if (rcpt.Code != 250)
                return new Outcome(mail.Code, rcpt.Code, 0, null, null, [], Explain(client));

            var (data, end) = await client.DataAsync(Header + $"Subject: {marker}\r\n\r\nbody\r\n");
            Assume.That(data.Code, Is.EqualTo(354), Explain(client));

            if (end?.Code != 250)
                return new Outcome(mail.Code, rcpt.Code, end?.Code ?? 0, null, null, [], Explain(client));

            var stored = await Server.Storage.WaitForMarkerAsync(marker, TimeSpan.FromSeconds(1));
            if (stored is not null)
                return new Outcome(mail.Code, rcpt.Code, end.Code, stored.Raw, stored.EnvelopeFrom, stored.EnvelopeTo, Explain(client));

            var queued = Server.Queue.Queued.FirstOrDefault(mail => mail.MessageContent.Contains(marker, StringComparison.Ordinal));

            return new Outcome(mail.Code, rcpt.Code, end.Code, queued?.MessageContent, queued?.EnvelopeFrom, queued?.EnvelopeTo ?? [], Explain(client));

        }

        /// <summary>
        /// The header section of a message, its folded lines unfolded (RFC 5322 §2.2.3).
        /// </summary>
        private static String[] HeaderLines(String Message)
        {
            var end = Message.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            return Regex.Replace(end < 0 ? Message : Message[..end], @"\r\n[ \t]", " ").Split("\r\n");
        }

        private static String[] Fields(String Message, String Name)
            => [ .. HeaderLines(Message).Where(line => line.StartsWith(Name + ":", StringComparison.OrdinalIgnoreCase)).Select(line => line[(Name.Length + 1)..].Trim()) ];

        /// <summary>
        /// A domain that is fully qualified (RFC 6409 §4.2): more than one label.
        /// </summary>
        private static Boolean FullyQualified(String Address)
            => Address.LastIndexOf('@') is var at and > 0 && Address[(at + 1)..].Trim('.').Contains('.');

        #endregion


        #region S-56: the message the MSA relays or delivers is RFC 5322's

        private static IEnumerable<TestCaseData> IncompleteMessages()
        {

            static TestCaseData Case(String Name, String Header, String RcptTo)
                => new TestCaseData(Header, RcptTo).SetName($"A submitted message goes on as RFC 5322 has it: {Name}")
                                                   .SetProperty("Finding", "S-56");

            yield return Case("no Date, relayed",           From,                   "bob@remote.example");
            yield return Case("no Date, delivered",         From,                   "alice@hermod.test");
            yield return Case("no From",                    Date,                   "bob@remote.example");
            yield return Case("a From without a domain",    "From: alice\r\n" + Date, "bob@remote.example");

        }

        [TestCaseSource(nameof(IncompleteMessages))]
        [Description("RFC 6409 §8: \"Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]\"; RFC 5322 §3.6: \"The only required header fields are the origination date field and the originator address field(s)\", §3.4.1: addr-spec = local-part \"@\" domain; RFC 6409 §4.2: \"If the MSA examines or alters the message text in any way, except to add trace header fields, it MUST ensure that all domains in address header fields are fully qualified\" - a message without Date or From, or with a From that names no domain, is refused (RFC 6409 §4.1: 554), or it goes on with them, as RFC 5321 §6.4 lets the server that takes submissions add \"a date, time, or time zone when none appears\"")]
        public async Task A_submitted_message_goes_on_as_RFC_5322_has_it(String Header, String RcptTo)
        {

            var outcome = await SubmitAsync(Header, RcptTo: RcptTo);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed or delivered" + outcome.Explanation);

            var from = Fields(outcome.Message!, "From");

            Assert.That(Fields(outcome.Message!, "Date"), Has.Length.EqualTo(1),                  "the Date field of the message that goes on" + outcome.Explanation);
            Assert.That(from,                             Has.Length.EqualTo(1),                  "the From field of the message that goes on" + outcome.Explanation);
            Assert.That(Regex.Matches(from[0], @"[^\s<>,;:""]+@[^\s<>,;:""]+").Select(match => match.Value),
                        Is.Not.Empty.And.All.Matches<String>(FullyQualified),                    $"the addresses of From: {from[0]}" + outcome.Explanation);

        }

        #endregion

        #region S-57: a Message-ID for the message that lacks one

        [Test(Description = "RFC 6409 §8.3: \"The MSA SHOULD add or replace the 'Message-ID' field, if it lacks it, or it is not valid syntax\"; RFC 5322 §3.6.4: \"every message SHOULD have a \\\"Message-ID:\\\" field\", msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS] - a submitted message without one goes on with one")]
        [Property("Finding", "S-57")]
        public async Task A_submitted_message_without_a_Message_ID_gets_one()
        {

            var outcome = await SubmitAsync(From + Date);

            Assert.That(outcome.EndOfData,                       Is.EqualTo(250),                                  outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Message-ID"), Has.Length.EqualTo(1).And.All.Match(@"^<[^<>@\s]+@[^<>@\s]+>$"),
                        "the Message-ID of the message that goes on" + outcome.Explanation);

        }


        [Test(Description = "RFC 6409 §8.3: the Message-ID is added \"if it lacks it, or it is not valid syntax\" - one of valid syntax goes on as the client gave it, and alone (a guard for S-57)")]
        [Property("Finding", "S-57")]
        public async Task The_Message_ID_of_a_submitted_message_is_kept()
        {

            var messageId = $"<{Guid.NewGuid():N}@client.example>";

            var outcome   = await SubmitAsync(From + Date + $"Message-ID: {messageId}\r\n");

            Assert.That(outcome.EndOfData,                           Is.EqualTo(250),                  outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Message-ID"), Is.EqualTo(new[] { messageId }),  outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Date"),       Is.EqualTo(new[] { Date[6..^2] }), "the Date the client gave" + outcome.Explanation);

        }


        [Test(Description = "RFC 5321 §6.4: adding a message-id or a date \"MAY be applied when necessary by an originating SMTP server, or one used as the target of SMTP as an initial posting (message submission) protocol\" - and \"there is at best great concern about fixes applied by a relay or delivery SMTP server that has little or no knowledge of the user or client machine\": a message from another server, not signed in, is delivered as it came, no Date and no Message-ID added (a guard for S-56 and S-57)")]
        [Property("Finding", "S-57")]
        public async Task A_message_from_another_server_is_delivered_as_it_came()
        {

            var outcome = await SubmitAsync(From, MailFrom: "sender@client.example", RcptTo: "alice@hermod.test", SignedIn: false);

            Assert.That(outcome.EndOfData,                           Is.EqualTo(250),   outcome.Explanation);
            Assert.That(outcome.Message,                             Is.Not.Null,       outcome.Explanation);
            Assert.That(Fields(outcome.Message!, "Date"),            Is.Empty,          "a Date the server added" + outcome.Explanation);
            Assert.That(Fields(outcome.Message!, "Message-ID"),      Is.Empty,          "a Message-ID the server added" + outcome.Explanation);

        }

        #endregion

        #region S-58: the envelope of a submission is fully qualified

        private static IEnumerable<TestCaseData> SingleLabelEnvelopes()
        {

            static TestCaseData Case(String Name, String MailFrom, String RcptTo)
                => new TestCaseData(MailFrom, RcptTo).SetName($"The envelope of a submission is fully qualified: {Name}")
                                                     .SetProperty("Finding", "S-58");

            yield return Case("a recipient at a single-label domain",  "alice@hermod.test",  "bob@intranet");
            yield return Case("a sender at a single-label domain",     "alice@intranet",     "bob@remote.example");

        }

        [TestCaseSource(nameof(SingleLabelEnvelopes))]
        [Description("RFC 6409 §4.2: \"The MSA MUST ensure that all domains in the SMTP envelope are fully qualified\", \"Reply code 554 is to be used to reject a MAIL, RCPT, or DATA command that contains improper domain references\"; RFC 5321 §6.4: the server that takes submissions MAY apply the \"Correction of addresses to proper FQDN format\" - a single-label domain in MAIL or RCPT is refused, or the message goes on with a fully qualified one")]
        public async Task The_envelope_of_a_submission_is_fully_qualified(String MailFrom, String RcptTo)
        {

            var outcome = await SubmitAsync(From.Replace("alice@hermod.test", MailFrom) + Date, MailFrom, RcptTo);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message,                                 Is.Not.Null,                                         "the message, relayed" + outcome.Explanation);
            Assert.That(new[] { outcome.EnvelopeFrom ?? "" }.Concat(outcome.EnvelopeTo),
                        Is.All.Matches<String>(FullyQualified),                                                                $"the envelope it went on with: <{outcome.EnvelopeFrom}> to {String.Join(", ", outcome.EnvelopeTo)}" + outcome.Explanation);

        }

        #endregion


        #region S-88: a Date and a Message-ID of RFC 5322's

        // date-time = [ day-of-week "," ] date time [CFWS] (RFC 5322 §3.3) - without the obsolete forms
        // of §4.3, which "MUST NOT" be generated, and with a comment at the end at most.
        private const String DateTimeSyntax = @"^(?:(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun),\s*)?\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)\s+\d{4}\s+\d{2}:\d{2}(?::\d{2})?\s+[+-]\d{4}(?:\s*\([^()]*\))?$";

        // msg-id = [CFWS] "<" id-left "@" id-right ">" [CFWS], id-left = dot-atom-text, id-right =
        // dot-atom-text / no-fold-literal (RFC 5322 §3.6.4).
        private const String MsgIdSyntax    = @"^<[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@(?:[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*|\[[!-Z^-~]*\])>$";

        private const String MessageId = "Message-ID: <0f3c2a@client.example>\r\n";

        private static IEnumerable<TestCaseData> BadDates()
        {

            static TestCaseData Case(String Name, String Header)
                => new TestCaseData(Header).SetName($"A submitted message goes on with one Date of RFC 5322: {Name}")
                                           .SetProperty("Finding", "S-88");

            yield return Case("a Date in ISO 8601",    From + "Date: 2026-11-26T10:00:00Z\r\n"            + MessageId);
            yield return Case("an empty Date",         From + "Date:\r\n"                                 + MessageId);
            yield return Case("two Date fields",       From + Date + "Date: Fri, 27 Nov 2026 10:00:00 +0000\r\n" + MessageId);

        }

        [TestCaseSource(nameof(BadDates))]
        [Description("RFC 6409 §8: \"Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]\", §8.2: \"The MSA MAY add a 'Date' field to the submitted message, if it lacks it, or correct the 'Date' field if it does not conform to [MESSAGE-FORMAT] syntax\"; RFC 5322 §3.6: orig-date, Min number 1, Max number 1, §3.3: date-time = [ day-of-week \",\" ] date time [CFWS] - a submitted message whose Date is no date-time, or which has two, is refused (RFC 6409 §4.1: 554), or it goes on with one Date that is one")]
        public async Task A_submitted_message_goes_on_with_one_Date_of_RFC_5322(String Header)
        {

            var outcome = await SubmitAsync(Header);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);
            Assert.That(Fields(outcome.Message!, "Date"), Has.Length.EqualTo(1).And.All.Match(DateTimeSyntax),
                        "the Date fields of the message that goes on" + outcome.Explanation);

        }


        private static IEnumerable<TestCaseData> BadMessageIds()
        {

            static TestCaseData Case(String Name, String Header)
                => new TestCaseData(Header).SetName($"A submitted message goes on with one Message-ID of RFC 5322: {Name}")
                                           .SetProperty("Finding", "S-88");

            yield return Case("a Message-ID without angle brackets",  From + Date + "Message-ID: 0f3c2a@client.example\r\n");
            yield return Case("a Message-ID without an @",            From + Date + "Message-ID: <0f3c2a>\r\n");
            yield return Case("an empty Message-ID",                  From + Date + "Message-ID:\r\n");
            yield return Case("two Message-ID fields",                From + Date + MessageId + "Message-ID: <1d4e5b@client.example>\r\n");

        }

        [TestCaseSource(nameof(BadMessageIds))]
        [Description("RFC 6409 §8.3: \"The MSA SHOULD add or replace the 'Message-ID' field, if it lacks it, or it is not valid syntax (as defined by [MESSAGE-FORMAT])\", §8: \"Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]\"; RFC 5322 §3.6: message-id, Max number 1, §3.6.4: msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS] - a submitted message whose Message-ID is no msg-id, or which has two, is refused, or it goes on with one Message-ID that is one")]
        public async Task A_submitted_message_goes_on_with_one_Message_ID_of_RFC_5322(String Header)
        {

            var outcome = await SubmitAsync(Header);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);
            Assert.That(Fields(outcome.Message!, "Message-ID"), Has.Length.EqualTo(1).And.All.Match(MsgIdSyntax),
                        "the Message-ID fields of the message that goes on" + outcome.Explanation);

        }


        private static IEnumerable<TestCaseData> GoodDatesAndMessageIds()
        {

            static TestCaseData Case(String Name, String DateValue, String MessageIdValue)
                => new TestCaseData(DateValue, MessageIdValue).SetName($"A Date and a Message-ID of RFC 5322 are kept: {Name}")
                                                              .SetProperty("Finding", "S-88");

            yield return Case("a zone of its own and a comment",    "Thu, 26 Nov 2026 11:00:00 +0100 (CET)",  "<0f3c2a@client.example>");
            yield return Case("no day of the week, no seconds",     "26 Nov 2026 10:00 -0500",                "<0f3c2a.1@client.example>");
            yield return Case("a Message-ID of a domain literal",   "Thu, 26 Nov 2026 10:00:00 +0000",        "<0f3c2a@[192.0.2.1]>");

        }

        [TestCaseSource(nameof(GoodDatesAndMessageIds))]
        [Description("RFC 5322 §3.3: day-of-week and second are optional, zone is any \"+\" / \"-\" 4DIGIT, CFWS may follow; §3.6.4: id-right = dot-atom-text / no-fold-literal - a submitted message whose Date and Message-ID are of RFC 5322 goes on with them as the client gave them (a guard for S-88)")]
        public async Task A_Date_and_a_Message_ID_of_RFC_5322_are_kept(String DateValue, String MessageIdValue)
        {

            var outcome = await SubmitAsync(From + $"Date: {DateValue}\r\nMessage-ID: {MessageIdValue}\r\n");

            Assert.That(outcome.EndOfData,                           Is.EqualTo(250),                       outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Date"),       Is.EqualTo(new[] { DateValue }),       outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Message-ID"), Is.EqualTo(new[] { MessageIdValue }),  outcome.Explanation);

        }


        [TestCase("Thu, 26Nov2026 11:00:00 +0100",  TestName = "A Date of the obsolete syntax is kept by the submission server: no white space around the month", Category = TestCategories.KnownIssue)]
        [TestCase("Thu, 26 Nov 2026 10:00:00GMT",   TestName = "A Date of the obsolete syntax is kept by the submission server: no white space before the zone")]
        [Property("Finding", "E-87")]
        [Description("RFC 5322 §4.3: obs-day = [CFWS] 1*2DIGIT [CFWS], obs-year = [CFWS] 2*DIGIT [CFWS], and a zone of letters has no white space before it that must be there; §4: the obsolete forms \"MUST be accepted and parsed by a conformant receiver\"; RFC 6409 §8.2: the MSA may \"correct the 'Date' field if it does not conform to [MESSAGE-FORMAT] syntax\" - this one does; the second case is a guard for E-87")]
        public async Task A_Date_of_the_obsolete_syntax_is_kept(String DateValue)
        {

            var outcome = await SubmitAsync(From + $"Date: {DateValue}\r\nMessage-ID: <0f3c2a@client.example>\r\n");

            Assert.That(outcome.EndOfData,                     Is.EqualTo(250),                  outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Date"), Is.EqualTo(new[] { DateValue }),  outcome.Explanation);

        }


        [Test(Description = "RFC 5321 §6.4: the changes a server that takes submissions may make \"MUST NOT be applied by an SMTP server that provides an intermediate relay function\" - a message from another server, not signed in, is delivered with the Date and the Message-ID it came with, of RFC 5322 or not (a guard for S-88)")]
        [Property("Finding", "S-88")]
        public async Task A_message_from_another_server_keeps_its_Date_and_Message_ID()
        {

            var outcome = await SubmitAsync(From + "Date: 2026-11-26T10:00:00Z\r\nMessage-ID: 0f3c2a@client.example\r\n",
                                            MailFrom: "sender@client.example", RcptTo: "alice@hermod.test", SignedIn: false);

            Assert.That(outcome.EndOfData,                           Is.EqualTo(250),                                 outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Date"),       Is.EqualTo(new[] { "2026-11-26T10:00:00Z" }),    outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Message-ID"), Is.EqualTo(new[] { "0f3c2a@client.example" }),   outcome.Explanation);

        }

        #endregion


        #region S-89: the address fields of a submission - fully qualified, of RFC 5322

        // The addresses of a field, roughly: what stands around an "@" outside quotes and comments.
        private static IEnumerable<String> AddressesOf(String Value)
            => Regex.Matches(Regex.Replace(Value, @"""(?:[^""\\]|\\.)*""|\([^()]*\)", " "), @"[^\s<>,;:""]+@[^\s<>,;:""]+").Select(match => match.Value);

        private static IEnumerable<TestCaseData> SingleLabelAddressFields()
        {

            static TestCaseData Case(String Name, String Field, String Value)
                => new TestCaseData(Field, Value).SetName($"The address fields of a submission are fully qualified: {Name}")
                                                 .SetProperty("Finding", "S-89");

            yield return Case("a To at a single-label domain",               "To",        "<bob@intranet>");
            yield return Case("a Cc at a single-label domain",               "Cc",        "carol@intranet");
            yield return Case("the second address of a To",                  "To",        "<bob@remote.example>, <carol@intranet>");
            yield return Case("a Reply-To at a single-label domain",         "Reply-To",  "<alice@intranet>");
            yield return Case("a Sender at a single-label domain",           "Sender",    "<alice@intranet>");

        }

        [TestCaseSource(nameof(SingleLabelAddressFields))]
        [Description("RFC 6409 §4.2: \"If the MSA examines or alters the message text in any way, except to add trace header fields [SMTP-MTA], it MUST ensure that all domains in address header fields are fully qualified\", \"Reply code 554 is to be used to reject a MAIL, RCPT, or DATA command that contains improper domain references\"; RFC 5321 §6.4 lets the server that takes submissions apply the \"Correction of addresses to proper FQDN format\" - a server that checks the From of a submission and adds its Date and Message-ID refuses a To, Cc, Reply-To or Sender at a single-label domain, or the message goes on with fully qualified ones")]
        public async Task The_address_fields_of_a_submission_are_fully_qualified(String Field, String Value)
        {

            var outcome = await SubmitAsync(From + Date + $"{Field}: {Value}\r\n");

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);

            var fields = Fields(outcome.Message!, Field);

            Assert.That(fields.SelectMany(AddressesOf), Is.Not.Empty.And.All.Matches<String>(FullyQualified),
                        $"the addresses of {Field}: {String.Join(" | ", fields)}" + outcome.Explanation);

        }


        private static IEnumerable<TestCaseData> IllegalAddressFields()
        {

            static TestCaseData Case(String Name, String Header)
                => new TestCaseData(Header).SetName($"A submission with an address field of no RFC 5322 syntax is refused: {Name}")
                                           .SetProperty("Finding", "S-89");

            yield return Case("a To without a domain",                       "To: bob@\r\n");
            yield return Case("a To without its closing angle bracket",      "To: <bob@remote.example\r\n");
            yield return Case("a Cc with two at signs",                      "Cc: carol@remote.example@other.example\r\n");
            yield return Case("a Reply-To without an at sign",               "Reply-To: alice at hermod.test\r\n");

        }

        [TestCaseSource(nameof(IllegalAddressFields))]
        [Description("RFC 6409 §5.1: \"If the MSA examines or alters the message text in any way, except to add trace header fields, it SHOULD reject messages with illegal address syntax in address header fields\", \"reply code 554 (with a suitable enhanced status code from [SMTP-CODES]) is used after end-of-data, if the message contains invalid addresses in the header\"; RFC 5322 §3.6.3: to = \"To:\" address-list CRLF, §3.4.1: addr-spec = local-part \"@\" domain - a server that checks the From of a submission and adds its Date and Message-ID does not send on a To, Cc or Reply-To that is no address-list (§4.1 lets it accept and bounce instead: then the message does not go on)")]
        public async Task A_submission_with_an_address_field_of_no_RFC_5322_syntax_is_refused(String Header)
        {

            var outcome = await SubmitAsync(From + Date + Header);

            Assert.That(outcome.Refused || outcome.Message is null, Is.True,
                        $"the message went on with {Header.TrimEnd()}" + outcome.Explanation);

        }


        private static IEnumerable<TestCaseData> GoodAddressFields()
        {

            static TestCaseData Case(String Name, String Field, String Value)
                => new TestCaseData(Field, Value).SetName($"Address fields of RFC 5322 go on as they are: {Name}")
                                                 .SetProperty("Finding", "S-89");

            yield return Case("a display name with a comma in quotes",       "To",        "\"Bob, the Builder\" <bob@remote.example>");
            yield return Case("an empty group",                              "To",        "undisclosed-recipients:;");
            yield return Case("a group of two",                              "Cc",        "Team: bob@remote.example, carol@remote.example;");
            yield return Case("a domain literal",                            "Cc",        "carol@[192.0.2.1]");
            yield return Case("a comment",                                   "Reply-To",  "alice@hermod.test (Alice)");

        }

        [TestCaseSource(nameof(GoodAddressFields))]
        [Description("RFC 5322 §3.4: address = mailbox / group, group = display-name \":\" [group-list] \";\" [CFWS], display-name = phrase (a quoted-string among them), domain = dot-atom / domain-literal - address fields of these forms are fully qualified and of RFC 5322, and a submission goes on with them as the client gave them (a guard for S-89)")]
        public async Task Address_fields_of_RFC_5322_go_on_as_they_are(String Field, String Value)
        {

            var outcome = await SubmitAsync(From + Date + $"{Field}: {Value}\r\n");

            Assert.That(outcome.EndOfData,                       Is.EqualTo(250),                 outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", Field),    Is.EqualTo(new[] { Value }),     outcome.Explanation);

        }


        [Test(Description = "RFC 5321 §3.3: \"Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC 2045 [21]) message header section or message body\" - a message from another server, not signed in, with a To at a single-label domain and a Cc of no syntax is delivered as it came: RFC 6409 §4.2 and §5.1 ask it of the MSA only (a guard for S-89)")]
        [Property("Finding", "S-89")]
        public async Task A_message_from_another_server_is_not_refused_for_its_address_fields()
        {

            var outcome = await SubmitAsync(From + Date + "To: <bob@intranet>\r\nCc: carol@\r\n", MailFrom: "sender@client.example", RcptTo: "alice@hermod.test", SignedIn: false);

            Assert.That(outcome.EndOfData,                       Is.EqualTo(250),                          outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "To"),     Is.EqualTo(new[] { "<bob@intranet>" }),   outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Cc"),     Is.EqualTo(new[] { "carol@" }),           outcome.Explanation);

        }

        #endregion


        #region S-90: the fields RFC 5322 has once, and the Sender of a From of several mailboxes

        private static IEnumerable<TestCaseData> FieldsGivenTwice()
        {

            static TestCaseData Case(String Name, String Header, String Field)
                => new TestCaseData(Header, Field).SetName($"A submitted message goes on with the fields RFC 5322 has once: {Name}")
                                                  .SetProperty("Finding", "S-90");

            yield return Case("two From fields",        From + Date + From,                                                                           "From");
            yield return Case("two Sender fields",      From + Date + "Sender: <alice@hermod.test>\r\nSender: <carol@hermod.test>\r\n",              "Sender");
            yield return Case("two Reply-To fields",    From + Date + "Reply-To: <alice@hermod.test>\r\nReply-To: <carol@hermod.test>\r\n",          "Reply-To");
            yield return Case("two To fields",          From + Date + "To: <bob@remote.example>\r\nTo: <dave@remote.example>\r\n",                    "To");
            yield return Case("two Cc fields",          From + Date + "Cc: <carol@remote.example>\r\nCc: <erin@remote.example>\r\n",                  "Cc");

        }

        [TestCaseSource(nameof(FieldsGivenTwice))]
        [Description("RFC 6409 §8: \"Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]\"; RFC 5322 §3.6: from, sender, reply-to, to, cc - Max number 1 - a submitted message with two of one of them is refused (RFC 6409 §6.3: \"Reply code 554 is used for syntactic problems in the data\"), or it goes on with one")]
        public async Task A_submitted_message_goes_on_with_the_fields_RFC_5322_has_once(String Header, String Field)
        {

            var outcome = await SubmitAsync(Header);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);
            Assert.That(Fields(outcome.Message!, Field), Has.Length.EqualTo(1),
                        $"the {Field} fields of the message that goes on" + outcome.Explanation);

        }


        [Test(Description = "RFC 5322 §3.6.2: \"If the from field contains more than one mailbox specification in the mailbox-list, then the sender field, containing the field name \\\"Sender\\\" and a single mailbox specification, MUST appear in the message\"; RFC 6409 §8: \"Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]\", §8.1: \"The MSA MAY add or replace the 'Sender' field, if the identity of the sender is known and this is not given in the 'From' field\" - a submitted message with a From of two mailboxes and no Sender is refused, or it goes on with one Sender of one mailbox")]
        [Property("Finding", "S-90")]
        public async Task A_submitted_message_with_a_From_of_two_mailboxes_goes_on_with_a_Sender()
        {

            var outcome = await SubmitAsync("From: <alice@hermod.test>, <carol@hermod.test>\r\n" + Date);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);

            var sender = Fields(outcome.Message!, "Sender");

            Assert.That(sender,                         Has.Length.EqualTo(1),         "the Sender field of the message that goes on" + outcome.Explanation);
            Assert.That(AddressesOf(sender[0]).Count(), Is.EqualTo(1),                 $"the mailboxes of Sender: {sender[0]}" + outcome.Explanation);

        }


        [Test(Description = "RFC 5322 §3.6.2: with a From of more than one mailbox, \"the sender field [...] MUST appear in the message\" - and so it may: a submitted message with a From of two mailboxes and a Sender of one goes on with them as the client gave them (a guard for S-90)")]
        [Property("Finding", "S-90")]
        public async Task A_submitted_From_of_two_mailboxes_with_a_Sender_goes_on_as_it_is()
        {

            var outcome = await SubmitAsync("From: <alice@hermod.test>, <carol@hermod.test>\r\nSender: <alice@hermod.test>\r\n" + Date);

            Assert.That(outcome.EndOfData,                          Is.EqualTo(250),                                                     outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "From"),      Is.EqualTo(new[] { "<alice@hermod.test>, <carol@hermod.test>" }),   outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Sender"),    Is.EqualTo(new[] { "<alice@hermod.test>" }),                         outcome.Explanation);

        }


        [Test(Description = "RFC 5322 §3.6: comments, keywords and optional fields - Max number unlimited - a submitted message with two Comments, two Keywords and two fields of its own goes on with all of them (a guard for S-90)")]
        [Property("Finding", "S-90")]
        public async Task Fields_RFC_5322_has_any_number_of_go_on_as_they_are()
        {

            var outcome = await SubmitAsync(From + Date + "Comments: one\r\nComments: two\r\nKeywords: a\r\nKeywords: b\r\nX-Tag: one\r\nX-Tag: two\r\n");

            Assert.That(outcome.EndOfData,                          Is.EqualTo(250),                         outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Comments"),  Is.EqualTo(new[] { "one", "two" }),      outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Keywords"),  Is.EqualTo(new[] { "a", "b" }),          outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "X-Tag"),     Is.EqualTo(new[] { "one", "two" }),      outcome.Explanation);

        }


        [Test(Description = "RFC 5321 §3.3: \"Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC 2045 [21]) message header section or message body\" - a message from another server, not signed in, with two To and two Cc fields is delivered as it came: RFC 6409 §8 asks it of the MSA only (a guard for S-90)")]
        [Property("Finding", "S-90")]
        public async Task A_message_from_another_server_is_not_refused_for_fields_given_twice()
        {

            var outcome = await SubmitAsync(From + Date + "To: <alice@hermod.test>\r\nTo: <bob@remote.example>\r\nCc: <carol@remote.example>\r\nCc: <erin@remote.example>\r\n",
                                            MailFrom: "sender@client.example", RcptTo: "alice@hermod.test", SignedIn: false);

            Assert.That(outcome.EndOfData,                          Is.EqualTo(250),   outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "To"),        Has.Length.EqualTo(2), outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "Cc"),        Has.Length.EqualTo(2), outcome.Explanation);

        }

        #endregion


        #region S-91: the Message-ID the server gives is not continued by the message

        [Test(Description = "RFC 6409 §8.3: \"The MSA SHOULD add or replace the 'Message-ID' field, if it lacks it\"; RFC 5322 §3.6.4: msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS]; §2.2.3: a line that begins with white space continues the field above it - a submitted message whose first line does is refused, or it goes on with a Message-ID of the server's alone")]
        [Property("Finding", "S-91")]
        public async Task The_Message_ID_the_server_gives_is_not_continued_by_the_message()
        {

            var outcome = await SubmitAsync(" and more\r\n" + From + Date);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);

            var messageIds = Fields(outcome.Message!, "Message-ID");

            Assert.That(messageIds,    Has.Length.EqualTo(1),                   "the Message-ID of the message that goes on" + outcome.Explanation);
            Assert.That(messageIds[0], Does.Match(@"^<[^<>\s@]+@[^<>\s@]+>$"),  outcome.Message);

        }

        #endregion


        #region S-92: a message that begins with an empty line has no header section

        // RFC 5322 §2.1: the body "is separated from the header section by an empty line (i.e., a line
        // with nothing preceding the CRLF)" - where the first line is that one, what follows is body.
        private static IEnumerable<TestCaseData> MessagesThatBeginWithAnEmptyLine()
        {

            static TestCaseData Case(String Name, String Begin)
                => new TestCaseData(Begin).SetName($"A submitted message goes on with a From in its header section: {Name} before the fields")
                                          .SetProperty("Finding", "S-92");

            yield return Case("an empty line",     "\r\n");
            yield return Case("two empty lines",   "\r\n\r\n");

        }

        [TestCaseSource(nameof(MessagesThatBeginWithAnEmptyLine))]
        [Description("RFC 6409 §8: \"Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]\"; RFC 5322 §3.6: \"The only required header fields are the origination date field and the originator address field(s)\"; §2.1: the body \"is separated from the header section by an empty line\" - a submitted message that begins with one has no From, only a body that reads like one: it is refused, or it goes on with a From in its header section")]
        public async Task A_submitted_message_that_begins_with_an_empty_line_has_no_From(String Begin)
        {

            var outcome = await SubmitAsync(Begin + From + Date + "Message-ID: <empty-line@client.example>\r\n");

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);
            Assert.That(Fields(outcome.Message!, "From"), Has.Length.EqualTo(1),
                        "the From fields in the header section of the message that goes on:\n" + outcome.Message);

        }


        [Test(Description = "RFC 5322 §2.1: \"The body is simply a sequence of characters that follows the header section\" - a submitted message whose body begins with empty lines and with lines that read like header fields goes on as the client gave it: those are no second From (a guard for S-92)")]
        [Property("Finding", "S-92")]
        public async Task Lines_of_the_body_that_read_like_fields_are_none()
        {

            const String body = "\r\nFrom: <carol@elsewhere.example>\r\nTo: bob@\r\n";

            var outcome = await SubmitAsync(From + Date + "\r\n" + body);

            Assert.That(outcome.EndOfData,                      Is.EqualTo(250),                              outcome.Explanation);
            Assert.That(Fields(outcome.Message ?? "", "From"),  Is.EqualTo(new[] { "<alice@hermod.test>" }),  outcome.Explanation);
            Assert.That(outcome.Message,                        Does.Contain("\r\n\r\n" + body),             outcome.Explanation);

        }

        #endregion


        #region S-93: every line of the header section is a header field

        // RFC 5322 §2.2: "Header fields are lines beginning with a field name, followed by a colon
        // (":"), followed by a field body" - "A field name MUST be composed of printable US-ASCII
        // characters (i.e., characters that have values between 33 and 126, inclusive), except colon."
        // RFC 6532 §3: "the header field names themselves must consist of ASCII characters only."
        private static IEnumerable<TestCaseData> LinesThatAreNoFields()
        {

            static TestCaseData Case(String Name, String Line, Boolean Below = false)
                => new TestCaseData(Line, Below).SetName($"A submitted message goes on with header fields only: {Name}")
                                                .SetProperty("Finding", "S-93");

            yield return Case("a first line without a colon",       "This line is no field");
            yield return Case("a line without a colon below them",  "This line is no field",  Below: true);
            yield return Case("a space in the field name",          "X Tag: a");
            yield return Case("a From_ line of an mbox file",       "From alice@hermod.test Thu Nov 26 10:00:00 2026");
            yield return Case("a field name that is not US-ASCII",  "X-Übung: b");
            yield return Case("a control character in the name",    "X-\u0001Tag: c");
            yield return Case("no field name before the colon",     ": d");

        }

        [TestCaseSource(nameof(LinesThatAreNoFields))]
        [Description("RFC 6409 §8: \"Any message forwarded or delivered by the MSA MUST conform to the requirements of [SMTP-MTA] and [MESSAGE-FORMAT]\"; RFC 5322 §2.2: \"Header fields are lines beginning with a field name, followed by a colon\", \"A field name MUST be composed of printable US-ASCII characters (i.e., characters that have values between 33 and 126, inclusive), except colon\" - a submitted message with a line in its header section that is no field is refused, or goes on without it")]
        public async Task A_submitted_message_goes_on_with_header_fields_only(String Line, Boolean Below)
        {

            const String messageId = "Message-ID: <no-field@client.example>\r\n";

            var outcome = await SubmitAsync(Below
                                                ? From + Date + messageId + Line + "\r\n"
                                                : Line + "\r\n" + From + Date + messageId);

            if (outcome.Refused)
                return;

            Assert.That(outcome.Message, Is.Not.Null, "the message, relayed" + outcome.Explanation);

            // obs-optional = field-name *WSP ":" (§4.5.8) is let through.
            Assert.That(HeaderLines(outcome.Message!).Where(line => !Regex.IsMatch(line, @"^[!-9;-~]+[ \t]*:")), Is.Empty,
                        "the lines of the header section that are no fields:\n" + outcome.Message);

        }


        [Test(Description = "RFC 5322 §3.6.8: an optional field's name is \"made up of the printable US-ASCII characters except SP and colon\" - all of them: a submitted message with fields named in digits and punctuation, with an empty one and with a folded one whose second line has no colon goes on with them as the client gave them (a guard for S-93)")]
        [Property("Finding", "S-93")]
        public async Task Fields_of_every_name_RFC_5322_has_go_on_as_they_are()
        {

            const String fields = "X_Tag/1.0(a)!#$%&'*+-.;<=>?@[\\]^`{|}~\": a\r\n" +
                                  "0: b\r\n" +
                                  "X-Empty:\r\n" +
                                  "X-Folded: one\r\n two, and no colon\r\n";

            var outcome = await SubmitAsync(fields + From + Date);

            Assert.That(outcome.EndOfData,  Is.EqualTo(250),              outcome.Explanation);
            Assert.That(outcome.Message,    Does.Contain("\r\n" + fields), outcome.Explanation);

        }


        [Test(Description = "RFC 5321 §3.3: \"Server SMTP systems SHOULD NOT reject messages based on perceived defects in the RFC 822 or MIME (RFC 2045 [21]) message header section or message body\" - a message from another server, not signed in, with a line in its header section that is no field is delivered with it (a guard for S-93)")]
        [Property("Finding", "S-93")]
        public async Task A_message_from_another_server_is_not_refused_for_a_line_that_is_no_field()
        {

            var outcome = await SubmitAsync(From + Date + "This line is no field\r\n",
                                            MailFrom: "sender@client.example", RcptTo: "alice@hermod.test", SignedIn: false);

            Assert.That(outcome.EndOfData,  Is.EqualTo(250),                                  outcome.Explanation);
            Assert.That(outcome.Message,    Does.Contain("\r\nThis line is no field\r\n"),    outcome.Explanation);

        }

        #endregion

    }

}
