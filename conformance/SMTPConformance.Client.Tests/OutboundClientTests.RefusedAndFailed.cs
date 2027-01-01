using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// A next hop that refuses one recipient at RCPT, accepts another, and then does not take the message. RFC
    /// 5321 §3.3: each RCPT has a reply of its own, and the one after the message is for those accepted.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region O-52: what the next hop said of a recipient, when the message fails for the others

        private const String RefusedRecipient   = "refused@outbound.test";
        private const String AcceptedRecipient  = "accepted@outbound.test";

        private static SmtpServerScript Answering(String ToRefused, String ToTheMessage)
            => new() {
                   RcptReply       = rcpt => rcpt.StartsWith("refused") ? ToRefused : "250 2.1.5 ok",
                   EndOfDataReply  = ToTheMessage
               };

        /// <summary>
        /// The Status field of the group of fields a recipient has in the reports queued, or null.
        /// </summary>
        private static String? ReportedStatusOf(CapturingMailQueue Queue, String Recipient)

            => Queue.Queued.
                     Where (mail   => mail.EnvelopeFrom.Length == 0).
                     SelectMany(mail => Regex.Split(mail.MessageContent ?? "", "\r\n\r\n")).
                     Where (group  => group.Contains($"Final-Recipient: rfc822; {Recipient}")).
                     Select(group  => Regex.Match(group, @"^Status: (\S+)", RegexOptions.Multiline).Groups[1].Value).
                     FirstOrDefault();

        private static Boolean IsToBeTriedAgain(CapturingMailQueue Queue, String Recipient)
            => Queue.Queued.Any(mail => mail.EnvelopeFrom.Length > 0 &&
                                        mail.EnvelopeTo.Contains(Recipient) &&
                                        mail.Status is QueueItemStatus.Deferred or QueueItemStatus.Pending or QueueItemStatus.Processing);


        [Test(Description = "RFC 5321 §4.2.1, 5yz: \"The SMTP client SHOULD NOT repeat the exact request (in the same sequence)\"; §6.1: a message that cannot be delivered is reported - 550 5.1.1 to RCPT is the answer for this recipient, whatever became of the message for the others: a 451 after it has them tried again, not this one")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "O-52")]
        public async Task A_recipient_refused_for_good_is_not_tried_again_with_the_others()
        {

            await using var server = ScriptedSmtpServer.Start(Answering("550 5.1.1 No such user", "451 4.3.0 Try again later"));

            var (queue, _) = await Relay(server, RefusedRecipient, AcceptedRecipient);

            Assert.Multiple(() => {
                Assert.That(ReportedStatusOf(queue, RefusedRecipient),   Is.EqualTo("5.1.1"),  "the refused one is reported"   + Explain(server));
                Assert.That(IsToBeTriedAgain(queue, RefusedRecipient),   Is.False,             "the refused one is not retried" + Explain(server));
                Assert.That(ReportedStatusOf(queue, AcceptedRecipient),  Is.Null,              "the accepted one is not reported yet" + Explain(server));
                Assert.That(IsToBeTriedAgain(queue, AcceptedRecipient),  Is.True,              "the accepted one is retried"   + Explain(server));
            });

        }


        [Test(Description = "RFC 3464 §2.3.4: the Status field \"indicates the delivery status of the message to that recipient\"; RFC 5321 §3.3: every RCPT has its own reply - of two recipients that fail for two reasons each is reported with its own")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "O-52")]
        public async Task Two_recipients_that_fail_differently_are_reported_with_their_own_status()
        {

            await using var server = ScriptedSmtpServer.Start(Answering("550 5.1.1 No such user", "554 5.6.0 Content not accepted"));

            var (queue, _) = await Relay(server, RefusedRecipient, AcceptedRecipient);

            Assert.Multiple(() => {
                Assert.That(ReportedStatusOf(queue, RefusedRecipient),   Is.EqualTo("5.1.1"),  Explain(server));
                Assert.That(ReportedStatusOf(queue, AcceptedRecipient),  Is.EqualTo("5.6.0"),  Explain(server));
            });

        }


        [Test(Description = "RFC 5321 §4.2.1, 4yz: \"the SMTP client SHOULD try again\" - a recipient refused for now was no recipient of the message the next hop then refused, and is tried again")]
        [Category(TestCategories.KnownIssue)]
        [Property("Finding", "O-52")]
        public async Task A_recipient_refused_for_now_is_tried_again_when_the_others_fail()
        {

            await using var server = ScriptedSmtpServer.Start(Answering("450 4.2.1 Mailbox busy", "554 5.6.0 Content not accepted"));

            var (queue, _) = await Relay(server, RefusedRecipient, AcceptedRecipient);

            Assert.Multiple(() => {
                Assert.That(ReportedStatusOf(queue, RefusedRecipient),   Is.Null,              Explain(server));
                Assert.That(IsToBeTriedAgain(queue, RefusedRecipient),   Is.True,              Explain(server));
                Assert.That(ReportedStatusOf(queue, AcceptedRecipient),  Is.EqualTo("5.6.0"),  Explain(server));
            });

        }


        [TestCase("250 2.1.5 ok",            "554 5.6.0 Content not accepted",  "5.6.0", "5.6.0",  TestName = "Two recipients accepted, the message refused: both are reported with it (a guard for O-52)")]
        [TestCase("550 5.1.1 No such user",  "250 2.0.0 Ok: queued",            "5.1.1", null,     TestName = "One recipient refused, the message taken: that one is reported (a guard for O-52)")]
        [Property("Finding", "O-52")]
        [Description("RFC 5321 §3.3, §6.1: the reply after the message is for every recipient accepted, and the one to RCPT for its own")]
        public async Task Recipients_are_reported_as_before(String ToRefused, String ToTheMessage, String Status, String? StatusOfTheOther)
        {

            await using var server = ScriptedSmtpServer.Start(Answering(ToRefused, ToTheMessage));

            var (queue, _) = await Relay(server, RefusedRecipient, AcceptedRecipient);

            Assert.Multiple(() => {
                Assert.That(ReportedStatusOf(queue, RefusedRecipient),   Is.EqualTo(Status),            Explain(server));
                Assert.That(ReportedStatusOf(queue, AcceptedRecipient),  Is.EqualTo(StatusOfTheOther),  Explain(server));
            });

        }

        #endregion


        #region O-57: what the next hop said of a recipient, when the connection is lost after it

        [TestCase("550 5.1.1 No such user",  "5.1.1", false,  Category = TestCategories.KnownIssue,  TestName = "The connection is lost after the message: a recipient refused for good is reported, and not tried again")]
        [TestCase("450 4.2.1 Mailbox busy",  null,    true,   TestName = "The connection is lost after the message: a recipient refused for now is tried again (a guard)")]
        [TestCase("250 2.1.5 ok",            null,    true,   TestName = "The connection is lost after the message: a recipient accepted is tried again (a guard)")]
        [Property("Finding", "O-57")]
        [Description("RFC 5321 §4.2.1, 5yz: \"The SMTP client SHOULD NOT repeat the exact request (in the same sequence)\" - a SHOULD; §3.3: every RCPT has its own reply, and a connection that is lost after it does not take back what it said")]
        public async Task The_reply_to_RCPT_outlives_the_connection(String ToTheOne, String? Status, Boolean TriedAgain)
        {

            var script = new SmtpServerScript {
                             RcptReply              = rcpt => rcpt.StartsWith("refused") ? ToTheOne : "250 2.1.5 ok",
                             HangUpAfterTheMessage  = true
                         };

            await using var server = ScriptedSmtpServer.Start(script);

            var (queue, _) = await Relay(server, RefusedRecipient, AcceptedRecipient);

            Assert.Multiple(() => {
                Assert.That(script.Transactions,                         Is.Not.Empty,            "the message was sent"                 + Explain(server));
                Assert.That(ReportedStatusOf(queue, RefusedRecipient),   Is.EqualTo(Status),      "the one is reported, or not"          + Explain(server));
                Assert.That(IsToBeTriedAgain(queue, RefusedRecipient),   Is.EqualTo(TriedAgain),  "the one is tried again, or not"       + Explain(server));
                Assert.That(ReportedStatusOf(queue, AcceptedRecipient),  Is.Null,                 "the accepted one is not reported yet" + Explain(server));
                Assert.That(IsToBeTriedAgain(queue, AcceptedRecipient),  Is.True,                 "the accepted one is tried again"      + Explain(server));
            });

        }

        #endregion

    }

}
