using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core;
using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// RFC 6710 §4.6: the priority of the reports Hermod writes on a message it relays - bounces,
    /// "delayed" and "relayed" DSNs. The message is received by a Hermod server with MT-PRIORITY on
    /// MAIL, queued for relay, and handed by the QueueProcessor to a scripted next hop; the reports
    /// land in a queue of their own, where their priority is the one they will be sent with.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Q-7: the priority of a report on a relayed message

        /// <summary>
        /// The queued message with the given priority - as the server determines one for a client
        /// that signed in (RFC 6710 §4.1), which the server of these relay runs has none of.
        /// </summary>
        private static Action<QueuedMail> WithPriority(SByte Priority)

            => mail => (typeof(QueuedMail).GetProperty(nameof(QueuedMail.Priority))
                            ?? throw new InvalidOperationException("QueuedMail.Priority is gone")).
                           SetValue(mail, Priority);

        private static ScriptedSmtpServer NextHopWithoutDsn()
            => ScriptedSmtpServer.Start(new SmtpServerScript { Extensions = [ "PIPELINING", "SIZE 10485760", "8BITMIME", "ENHANCEDSTATUSCODES" ] });


        public static IEnumerable<TestCaseData> ReportsOnAPrioritizedMessage()
        {

            yield return new TestCaseData("bounce",  "MAIL FROM:<app@client.example> MT-PRIORITY=-3", "RCPT TO:<gone@outbound.test>",                          null,         -3).
                             SetName("A bounce has the priority of the message: MT-PRIORITY=-3").SetProperty("Finding", "Q-7");

            yield return new TestCaseData("delayed", "MAIL FROM:<app@client.example> MT-PRIORITY=-5", "RCPT TO:<later@outbound.test> NOTIFY=DELAY,FAILURE", null,         -5).
                             SetName("A delayed DSN has the priority of the message: MT-PRIORITY=-5").SetProperty("Finding", "Q-7");

            yield return new TestCaseData("relayed", "MAIL FROM:<app@client.example> MT-PRIORITY=-2", "RCPT TO:<asked@outbound.test> NOTIFY=SUCCESS",       null,         -2).
                             SetName("A relayed DSN has the priority of the message: MT-PRIORITY=-2").SetProperty("Finding", "Q-7");

            yield return new TestCaseData("bounce",  "MAIL FROM:<app@client.example>",                "RCPT TO:<gone@outbound.test>",                          (SByte?) 4,   4).
                             SetName("A bounce has the priority of the message: 4, as a client that signed in may ask for").SetProperty("Finding", "Q-7");

            yield return new TestCaseData("bounce",  "MAIL FROM:<app@client.example>",                "RCPT TO:<gone@outbound.test>",                          null,         0).
                             SetName("A bounce on a message without MT-PRIORITY has priority 0 (a guard for Q-7)").SetProperty("Finding", "Q-7");

        }


        [TestCaseSource(nameof(ReportsOnAPrioritizedMessage))]
        [Description("RFC 6710 §4.6: \"An MTA that needs to generate a delivery report (whether for successful delivery or delayed/failed delivery) for a message it is processing SHOULD use the priority value of the message as the priority of the generated delivery report\" - the report is queued with the priority the message was queued with")]
        public async Task A_report_has_the_priority_of_the_message(String Kind, String MailFrom, String RcptTo, SByte? Priority, Int32 Expected)
        {

            await using var nextHop = Kind switch {
                                          "bounce"  => NextHopRefusing("550 5.1.1 No such user"),
                                          "delayed" => NextHopRefusing("451 4.3.0 Try again later"),
                                          _         => NextHopWithoutDsn()
                                      };

            var run    = await RelayThroughHermod(nextHop, MailFrom, [ RcptTo ],
                                                  BeforeDelivery: Priority is { } priority ? WithPriority(priority) : null,
                                                  Config:         Kind == "delayed" ? DelayAtOnce : null);
            var report = run.Reports.FirstOrDefault();

            Assume.That(report, Is.Not.Null, $"a {Kind} report" + run.Explain(nextHop));
            Assume.That((Int32) run.Relayed.Priority, Is.EqualTo(Expected), "the message is queued with its priority" + run.Explain(nextHop));

            Assert.That((Int32) report!.Priority, Is.EqualTo(Expected), run.Explain(nextHop));

        }

        #endregion

    }

}
