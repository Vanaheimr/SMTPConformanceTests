using System.Text;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;

using SMTPConformance.Core;

namespace SMTPConformance.MessageFormat.Tests
{

    /// <summary>
    /// The message id as the older reader has it, with comments around and inside (RFC 5322 §3.6.4,
    /// §4.5.4), and a Sender who is the author (§3.6.2).
    /// </summary>
    [TestFixture]
    public sealed class MessageIdAndSenderTests
    {

        #region E-71: a message id with comments and white space

        private static readonly Object?[][] MessageIds = [
            [ "<1@example.org>",                                                 "1@example.org",              false ],
            [ "  <1@example.org>  ",                                             "1@example.org",              false ],
            [ "<1@[192.0.2.1]>",                                                 "1@[192.0.2.1]",              false ],
            [ "<1@example.org> (added by postmaster@example.net)",               "1@example.org",              true  ],
            [ "(the first) <1@example.org>",                                     "1@example.org",              true  ],
            [ "<1 @ example.org>",                                               "1@example.org",              true  ],
            [ "<1234   @   local(blah)  .machine .example>",                     "1234@local.machine.example", true  ]
        ];

        private static IEnumerable<TestCaseData> Ids()
            => MessageIds.Select(row => {
                                     var data = new TestCaseData(row[0], row[1]);
                                     return (Boolean) row[2]! ? data.SetCategory(TestCategories.KnownIssue) : data;
                                 });

        private static IEnumerable<TestCaseData> IdsOfTheGuard()
            => MessageIds.Select(row => new TestCaseData(row[0], row[1]));

        [TestCaseSource(nameof(Ids))]
        [Description("RFC 5322 §3.6.4: msg-id = [CFWS] \"<\" id-left \"@\" id-right \">\" [CFWS], and \"the msg-id is what is contained between the two angle bracket characters\"; §4: the obsolete forms \"MUST be accepted and parsed by a conformant receiver\" - the last is the one of Appendix A.6.3")]
        [Property("Finding", "E-71")]
        public void A_message_id_is_read_without_what_is_around_it(String Field, String Expected)
            => Assert.That(EMail.Parse([ "From: john@example.org", $"Message-ID: {Field}", "", "Text." ]).MessageId?.ToString(), Is.EqualTo(Expected));


        [TestCaseSource(nameof(Ids))]
        [Description("RFC 5322 §3.6.4: \"The \"In-Reply-To:\" field will contain the contents of the \"Message-ID:\" field of the message to which this one is a reply\" - the id EMail reads is the one an answer names, whatever is around it")]
        [Property("Finding", "E-71")]
        public void An_answer_names_the_message_id_it_answers(String Field, String Expected)
        {

            var id      = EMail.Parse([ "From: john@example.org", $"Message-ID: {Field}", "", "Text." ]).MessageId;
            var builder = new TextEMailBuilder {
                              From       = EMailAddress.Parse("jane@example.net"),
                              To         = EMailAddress.Parse("john@example.org"),
                              Subject    = "Re: Hi",
                              Text       = "Text.",
                              Reference  = id
                          };
            EMail mail  = builder;

            Assert.That(mail.ToText().Where(line => line.StartsWith("In-Reply-To:")), Is.EqualTo(new[] { $"In-Reply-To: <{Expected}>" }));

        }


        [TestCaseSource(nameof(IdsOfTheGuard))]
        [Description("RFC 5322 §3.6.4 - a guard for E-71: the MIME reader reads the same ids")]
        [Property("Finding", "E-71")]
        public void The_MIME_reader_reads_the_same_message_id(String Field, String Expected)
            => Assert.That(MimeMessage.Parse(Encoding.ASCII.GetBytes($"From: john@example.org\r\nMessage-ID: {Field}\r\n\r\nText.\r\n")).MessageId, Is.EqualTo(Expected));

        #endregion

        #region E-72: a Sender who is the author

        [TestCase("Jane",       "jane@example.org",   false,  Category = TestCategories.KnownIssue)]
        [TestCase(null,         "jane@EXAMPLE.org",   false,  Category = TestCategories.KnownIssue)]
        [TestCase("Secretary",  "office@example.org", true)]
        [TestCase("Jane",       "Jane@example.org",   true)]
        [Description("RFC 5322 §3.6.2: \"If the originator of the message can be indicated by a single mailbox and the author and transmitter are identical, the \"Sender:\" field SHOULD NOT be used. Otherwise, both fields SHOULD appear\" - a SHOULD; the local-part is the one of another mailbox in another case (RFC 5321 §2.4)")]
        [Property("Finding", "E-72")]
        public void The_author_is_not_named_again_as_the_sender(String? Name, String Address, Boolean Written)
        {

            var lines = Encoding.ASCII.GetString(new MimeMessageBuilder {
                                                     From     = new MailboxAddress("Jane", "jane@example.org"),
                                                     Sender   = new MailboxAddress(Name,   Address),
                                                     To       = { new MailboxAddress("John", "john@example.net") },
                                                     Subject  = "Hi",
                                                     Body     = new MimeTextPart("Text.\r\n")
                                                 }.ToBytes()).Split("\r\n");

            Assert.That(lines.Any(line => line.StartsWith("Sender:")), Is.EqualTo(Written));

        }

        #endregion

    }

}
