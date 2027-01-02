using System.Net;
using System.Text.RegularExpressions;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.DNS;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// Who said so: the reports on a message that failed before the next hop was asked to take it.
    /// RFC 3464 §2.3.6 has a reader tell from the Remote-MTA field whether the Diagnostic-Code is the
    /// next hop's or the relay's own - and RFC 3461 §9.2 has the next hop's transcribed as it was.
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Setup

        /// <summary>
        /// A message the relay reports on, and how the relay comes to do so.
        /// </summary>
        private sealed record ReportedAttempt(SmtpServerScript                               Script,
                                              String                                         MailFrom        = "MAIL FROM:<app@client.example>",
                                              String                                         Recipient       = "gone@outbound.test",
                                              String[]?                                      Header          = null,
                                              String[]?                                      Body            = null,
                                              Action<QueuedMail>?                            BeforeDelivery  = null,
                                              Func<ScriptedSmtpServer, SMTPOutboundClient>?  Client          = null,
                                              Boolean                                        Delayed         = false);

        /// <summary>
        /// Relay the message, and return the report - a "failed" one, or the "delayed" one of a
        /// message that stays in the queue - with the replies the next hop gave.
        /// </summary>
        private static async Task<(String Report, IReadOnlyList<String> Replies, String Explanation)> ReportOn(ReportedAttempt Attempt)
        {

            await using var nextHop = ScriptedSmtpServer.Start(Attempt.Script);

            var run    = await RelayThroughHermod(nextHop,
                                                  Attempt.MailFrom,
                                                  [ $"RCPT TO:<{Attempt.Recipient}> NOTIFY=FAILURE,DELAY" ],
                                                  Attempt.Body,
                                                  Attempt.BeforeDelivery,
                                                  Attempt.Delayed ? DelayAtOnce : null,
                                                  Attempt.Client?.Invoke(nextHop),
                                                  Attempt.Header);
            var report = run.Reports.SingleOrDefault()?.MessageContent;

            Assume.That(report,                          Is.Not.Null,                                           "a report is queued" + run.Explain(nextHop));
            Assume.That(StatusField(report!, "Action"),  Is.EqualTo(Attempt.Delayed ? "delayed" : "failed"),    run.Explain(nextHop));

            return (report!, RepliesOf(nextHop), run.Explain(nextHop));

        }

        /// <summary>
        /// Every reply the scripted server gave, the lines of one joined by a space - as SmtpDiagnostic
        /// reads them from a report, unfolded.
        /// </summary>
        private static IReadOnlyList<String> RepliesOf(ScriptedSmtpServer Server)
        {

            var replies  = new List<String>();
            var lines    = new List<String>();

            foreach (var text in Regex.Split(Server.Transcript, @"<CR><LF>|<CRLF>|\r\n|\n").Select(text => Regex.Replace(text, "^S: ", "")))
            {

                if (!Regex.IsMatch(text, "^[2-5][0-9]{2}(?:[ -]|$)"))
                    continue;

                lines.Add(text);

                if (text.Length == 3 || text[3] == ' ')
                {
                    replies.Add(String.Join(" ", lines));
                    lines.Clear();
                }

            }

            return replies;

        }

        private static SMTPOutboundClient ClientWith(ScriptedSmtpServer Server, Func<SmtpOutboundConfig, SmtpOutboundConfig> Change)
            => new (Change(ConfigFor(Server)), null, new StubDnsClient(), new CapturingLogger());

        private static SmtpOutboundConfig SignedIn(SmtpOutboundConfig Config)
            => Config with { SmartHostUsername = "relay-user", SmartHostPassword = "relay-secret", SmartHostAuthWithoutTls = true };

        private static readonly String[] Without8BitMime = [ "PIPELINING", "SIZE 10485760", "ENHANCEDSTATUSCODES", "SMTPUTF8", "DSN" ];
        private static readonly String[] WithoutSmtpUtf8 = [ "PIPELINING", "SIZE 10485760", "8BITMIME", "ENHANCEDSTATUSCODES", "DSN" ];

        #endregion


        #region D-24: what the relay found out itself is not the next hop's answer

        public static IEnumerable<TestCaseData> FailuresTheRelayFound()
        {

            TestCaseData Case(String Name, Func<ReportedAttempt> Attempt)
                => new TestCaseData(Attempt).SetName($"The report does not put the relay's words into the next hop's mouth: {Name}")
                                            .SetProperty("Finding", "D-24");

            yield return Case("no 8BITMIME for 8-bit text",
                              () => new (new SmtpServerScript { Extensions = Without8BitMime },
                                         "MAIL FROM:<app@client.example> BODY=8BITMIME",
                                         Header: [ "MIME-Version: 1.0", "Content-Type: text/plain; charset=utf-8", "Content-Transfer-Encoding: 8bit" ],
                                         Body:   [ "Schöne Grüße" ]));

            yield return Case("no BINARYMIME for a line of 1200 octets",
                              () => new (new SmtpServerScript(),
                                         Body: [ new String('x', 1200) ]));

            yield return Case("no SMTPUTF8 for a recipient in UTF-8",
                              () => new (new SmtpServerScript { Extensions = WithoutSmtpUtf8 },
                                         "MAIL FROM:<app@client.example> SMTPUTF8",
                                         Recipient: "jörg@outbound.test"));

            yield return Case("no REQUIRETLS",
                              () => new (TlsNextHop(RequireTls: false),
                                         BeforeDelivery: TaggedRequireTls));

            yield return Case("no STARTTLS where the relay requires it",
                              () => new (new SmtpServerScript(),
                                         Client:  server => ClientWith(server, config => config with { RequireStartTls = true }),
                                         Delayed: true));

            yield return Case("a STARTTLS refused where the relay requires it",
                              () => new (new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), StartTlsReply = "454 4.7.0 TLS not available due to temporary reason" },
                                         Client:  server => ClientWith(server, config => config with { RequireStartTls = true }),
                                         Delayed: true));

            yield return Case("a certificate the relay does not trust",
                              () => new (new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate() },
                                         Client:  server => ClientWith(server, config => config with { RequireStartTls = true, RequireValidCertificate = true, RemoteCertificateValidator = (_, _, _, _) => false }),
                                         Delayed: true));

            yield return Case("no AUTH at a smart host the relay has to sign in to",
                              () => new (new SmtpServerScript(),
                                         Client:  server => ClientWith(server, SignedIn),
                                         Delayed: true));

            yield return Case("a session refused at one address, and another address not reached",
                              () => new (new SmtpServerScript { Greeting = "554 5.7.1 no SMTP service for you" },
                                         Client:  server => {
                                                      var dns = new StubDnsClient();
                                                      dns.Answer("smart.route.test", DNSResourceRecordTypes.A, Address("smart.route.test", "127.0.0.1"),
                                                                                                               Address("smart.route.test", "127.0.0.2"));
                                                      return new SMTPOutboundClient(ConfigFor(server) with { SmartHost = "smart.route.test" }, null, dns, new CapturingLogger());
                                                  },
                                         Delayed: true));

        }

        [TestCaseSource(nameof(FailuresTheRelayFound))]
        [Description("RFC 3464 §2.3.6: \"When interpreting a DSN, the presence of a Remote-MTA field indicates that the Diagnostic Code was issued by the Remote MTA. The absence of a Remote-MTA indicates that the Diagnostic Code was issued by the Reporting MTA\"; RFC 3461 §9.2: of an \"smtp\" diagnostic-code, \"For a single-line SMTP reply to an SMTP command, the diagnostic-code SHOULD be an exact transcription of the reply\" - with a Remote-MTA, the Diagnostic-Code is a reply that MTA gave")]
        public async Task What_the_relay_found_out_is_not_reported_as_the_next_hops_reply(Func<Object> Attempt)
        {

            var (report, replies, explanation) = await ReportOn((ReportedAttempt) Attempt());

            if (StatusField(report, "Remote-MTA") is not null && StatusField(report, "Diagnostic-Code") is { } diagnostic)
                Assert.That(replies, Does.Contain(SmtpDiagnostic(report)), $"\"{diagnostic}\" is no reply of the next hop" + explanation);

        }


        [Test(Description = "RFC 3464 §2.3.5: the Remote-MTA field \"MUST NOT be included if no remote MTA was involved in the attempted delivery of the message to that recipient\" - the lookup of the TLSA records of the next hop fails (RFC 7672 §2.1.2), and it is never connected to")]
        [Property("Finding", "D-24")]
        public async Task A_next_hop_that_was_never_connected_to_is_not_named_as_Remote_MTA()
        {

            await using var nextHop = ScriptedSmtpServer.Start(new SmtpServerScript());
            using var zone = new DaneZone();
            zone.Host("mx.localhost");
            zone.Dns.Fail($"_{nextHop.Port}._tcp.mx.localhost", DNSResourceRecordTypes.TLSA, DNSResponseCodes.ServerFailure);

            var run    = await RelayThroughHermod(nextHop, "MAIL FROM:<app@client.example>", [ "RCPT TO:<gone@outbound.test> NOTIFY=FAILURE,DELAY" ],
                                                  Config: DelayAtOnce,
                                                  Client: zone.SmartHostClient("mx.localhost", nextHop));
            var report = run.Reports.SingleOrDefault()?.MessageContent;

            Assume.That(report,           Is.Not.Null, "a delayed DSN is queued" + run.Explain(nextHop));
            Assume.That(nextHop.Sessions, Is.Empty,    "nobody connected to the next hop" + run.Explain(nextHop));

            Assert.That(StatusField(report!, "Remote-MTA"), Is.Null, run.Explain(nextHop));

        }


        public static IEnumerable<TestCaseData> RefusalsOfTheNextHop()
        {

            TestCaseData Case(String Name, Func<ReportedAttempt> Attempt, String Reply)
                => new TestCaseData(Attempt, Reply).SetName($"The report names the next hop that refused, and what it said: {Name} (a guard)")
                                                   .SetProperty("Finding", "D-24");

            yield return Case("the greeting",  () => new (new SmtpServerScript { Greeting  = "554 5.7.1 no SMTP service for you" }),   "554 5.7.1 no SMTP service for you");
            yield return Case("MAIL",          () => new (new SmtpServerScript { MailReply = "550 5.7.1 Sender refused" }),            "550 5.7.1 Sender refused");
            yield return Case("RCPT",          () => new (new SmtpServerScript { RcptReply = _ => NoSuchUser }),                       NoSuchUser);
            yield return Case("RCPT, for now", () => new (new SmtpServerScript { RcptReply = _ => "450 4.2.1 Mailbox busy" }, Delayed: true), "450 4.2.1 Mailbox busy");

        }

        [TestCaseSource(nameof(RefusalsOfTheNextHop))]
        [Description("RFC 3461 §6.3 (h), (i): \"For DSNs resulting from attempts to relay a message to one or more recipients via SMTP, the Remote-MTA field MUST be supplied for each of those recipients\", and \"the Diagnostic-Code MUST be supplied\"")]
        public async Task A_refusal_of_the_next_hop_is_reported_as_its_reply(Func<Object> Attempt, String Reply)
        {

            var (report, _, explanation) = await ReportOn((ReportedAttempt) Attempt());

            Assert.Multiple(() => {
                Assert.That(StatusField(report, "Remote-MTA"), Does.Contain("127.0.0.1"), explanation);
                Assert.That(SmtpDiagnostic(report),            Is.EqualTo(Reply),         explanation);
            });

        }

        #endregion

        #region D-25: a session refused in several lines

        private const String MultiLineSession  = "554-5.7.1 no SMTP service for you\r\n554 5.7.1 see https://mx.outbound.test/why";
        private const String MultiLineBusy     = "421-4.3.2 Service not available\r\n421 4.3.2 try again later";
        private const String MultiLineAuth     = "535-5.7.8 Username and password not accepted\r\n535 5.7.8 see https://mx.outbound.test/why";

        public static IEnumerable<TestCaseData> SessionsRefusedInSeveralLines()
        {

            TestCaseData Case(String Name, Func<ReportedAttempt> Attempt, String Reply)
                => new TestCaseData(Attempt, Reply).SetName($"A session refused in several lines is transcribed line by line: {Name}")
                                                   .SetProperty("Finding", "D-25");

            yield return Case("the greeting",
                              () => new (new SmtpServerScript { Greeting = MultiLineSession }),                                   MultiLineSession);

            yield return Case("the greeting, for now",
                              () => new (new SmtpServerScript { Greeting = MultiLineBusy }, Delayed: true),                       MultiLineBusy);

            yield return Case("EHLO",
                              () => new (new SmtpServerScript { EhloReply = MultiLineSession.Split("\r\n") }),                    MultiLineSession);

            yield return Case("EHLO inside TLS",
                              () => new (new SmtpServerScript { Certificate = TestCertificate.CreateServerCertificate(), EhloReplyInTls = MultiLineSession.Split("\r\n") }),
                                                                                                                                  MultiLineSession);

            yield return Case("AUTH",
                              () => new (new SmtpServerScript { AuthMechanisms = [ "PLAIN" ], AuthBeforeTls = true, AuthReply = MultiLineAuth },
                                         Client: server => ClientWith(server, SignedIn), Delayed: true),                          MultiLineAuth);

        }

        [TestCaseSource(nameof(SessionsRefusedInSeveralLines))]
        [Description("RFC 3461 §9.2: \"For multi-line SMTP replies, it is necessary to insert a SPACE before each line after the first\" - each line with its reply code, as in \"Diagnostic-Code: smtp ; 550-mailbox unavailable\" and \" 550 user has moved with no forwarding address\"; so for a reply that refuses the session, not the message (what D-16 was for MAIL, RCPT and the message)")]
        public async Task A_session_refused_in_several_lines_is_transcribed_line_by_line(Func<Object> Attempt, String Reply)
        {

            var (report, _, explanation) = await ReportOn((ReportedAttempt) Attempt());

            Assert.That(SmtpDiagnostic(report), Is.EqualTo(String.Join(" ", Reply.Split("\r\n"))), explanation);

        }

        #endregion

    }

}
