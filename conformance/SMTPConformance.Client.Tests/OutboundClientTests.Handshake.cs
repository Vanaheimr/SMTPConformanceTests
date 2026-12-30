using System.Collections.Concurrent;
using System.Diagnostics;

using NUnit.Framework;

using org.GraphDefined.Vanaheimr.Hermod.Mail;
using org.GraphDefined.Vanaheimr.Hermod.SMTP;

using SMTPConformance.Core.Fixtures;
using SMTPConformance.Core.RawSmtp;
using SMTPConformance.Core.Scripted;

namespace SMTPConformance.Client.Tests
{

    /// <summary>
    /// A next hop that answers STARTTLS with 220 and fails the TLS handshake: how long the relay waits
    /// for it (RFC 5321 §4.5.3.2), what becomes of a message that does not need TLS (RFC 8689 §4.2.2,
    /// RFC 8461 §5, RFC 7435 §4), and what the TLS report says of it (RFC 8460 §4.3).
    /// </summary>
    public sealed partial class OutboundClientTests
    {

        #region Helpers

        /// <summary>
        /// A next hop whose STARTTLS leads to no TLS, and which takes mail without it.
        /// </summary>
        private static SmtpServerScript WithBroken(BrokenHandshake How)

            => new () {
                   Certificate         = TestCertificate.CreateServerCertificate("localhost"),
                   InsteadOfHandshake  = BrokenHandshakes.Of(How)
               };

        /// <summary>
        /// Send through the smart host "localhost", the policy domain (RFC 8461 §3.4), whose MTA-STS
        /// policy has the mode given - none without one.
        /// </summary>
        private static async Task<(SendResult Result, IReadOnlyList<TlsRptEvent> Events, String Explanation)> SendThrough(ScriptedSmtpServer                              Server,
                                                                                                                           EMailEnvelop                                    Envelope,
                                                                                                                           String?                                         StsMode    = null,
                                                                                                                           Func<SmtpOutboundConfig, SmtpOutboundConfig>?   Configure  = null)
        {

            var dns     = new StubDnsClient();

            if (StsMode is not null)
                MtaStsPolicyHost.Announce(dns, "localhost", "v=STSv1; id=20261229;");

            var events  = new ConcurrentQueue<TlsRptEvent>();
            var log     = new CapturingLogger();
            var config  = ConfigFor(Server, ReadTimeoutMs: 5_000) with {
                              SmartHost          = "localhost",
                              MtaStsHttpHandler  = StsMode is not null
                                                       ? new MtaStsPolicyHost("localhost") { Policy = $"version: STSv1\r\nmode: {StsMode}\r\nmx: localhost\r\nmax_age: 604800\r\n" }
                                                       : null
                          };

            var client  = new SMTPOutboundClient(Configure?.Invoke(config) ?? config, null, dns, log, events.Enqueue);
            var result  = await SendWith(client, Envelope, Server);

            return (result, [ .. events ], $"{result.Status} {result.ResponseCode} {result.ResponseText}\nevents: {String.Join(", ", events)}\n--- client log ---\n{log}{Explain(Server)}");

        }

        /// <summary>
        /// The transactions that came to their end of data, outside TLS.
        /// </summary>
        private static Int32 InCleartext(SmtpServerScript Script)
            => Script.Transactions.Count(transaction => !transaction.Tls && transaction.DataLines.Count > 0);

        #endregion


        #region O-45: a handshake that does not end

        // A timer of 2 seconds for each reply. The next hop never finishes the handshake.
        [TestCase(BrokenHandshake.Silent,   TestName = "The_relay_does_not_wait_without_end_for_a_TLS_handshake(the ClientHello is not answered)")]
        [TestCase(BrokenHandshake.Trickle,  TestName = "The_relay_does_not_wait_without_end_for_a_TLS_handshake(an octet now and then)")]
        [Description("RFC 5321 §4.5.3.2: \"An SMTP client MUST provide a timeout mechanism. It MUST use per-command timeouts rather than somehow trying to time the entire mail transaction\" - the TLS handshake is what the server owes after its 220 to STARTTLS (RFC 3207 §4)")]
        [Property("Finding", "O-45")]
        public async Task The_relay_does_not_wait_without_end_for_a_TLS_handshake(BrokenHandshake How)
        {

            var script = WithBroken(How);
            await using var server = ScriptedSmtpServer.Start(script);

            var sender = new MailSender(new CapturingMailQueue(), new CapturingLogger(), ClientFor(server, ReadTimeoutMs: 2_000));

            // The token ends a client that would never return: that is the failure, not a result.
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(20));

            var clock  = Stopwatch.StartNew();
            var send   = sender.SendDirectAsync(Envelope([ "you@outbound.test" ]), cts.Token);
            var first  = await Task.WhenAny(send, Task.Delay(TimeSpan.FromSeconds(12)));
            clock.Stop();

            var inTime = first == send;

            // Whatever came of it, the client is gone before the server is.
            try
            {
                await cts.CancelAsync();
                await send;
            }
            catch (OperationCanceledException)
            { }

            Assert.That(inTime, Is.True, $"with a timer of 2 seconds, the relay still waits after {clock.Elapsed.TotalSeconds:F0} s{Explain(server)}");

        }


        [Test(Description = "RFC 5321 §4.5.3.2: a next hop that takes its time with the handshake, but not longer than the timer, gets the message inside TLS - a guard")]
        [Property("Finding", "O-45")]
        public async Task A_slow_TLS_handshake_in_time_is_waited_for()
        {

            var certificate = TestCertificate.CreateServerCertificate("localhost");
            var inside      = new SmtpServerScript { Greeting = "" };

            await using var server = ScriptedSmtpServer.Start(async session => {

                                         await session.ReplyAsync("220 scripted.test ESMTP ready");
                                         await session.ReadCommandAsync();
                                         await session.ReplyAsync("250-scripted.test Hello", "250 STARTTLS");
                                         await session.ReadCommandAsync();
                                         await session.ReplyAsync("220 2.0.0 Ready to start TLS");
                                         await Task.Delay(TimeSpan.FromSeconds(1.5));
                                         await session.UpgradeToTlsAsServerAsync(certificate);
                                         await inside.RunAsync(session);

                                     });

            var result = await SendDirect(server, Envelope([ "you@outbound.test" ]), ReadTimeoutMs: 5_000);

            Assert.Multiple(() => {
                Assert.That(result.Status,                              Is.EqualTo(SendStatus.Success), $"{result.ResponseCode} {result.ResponseText}{Explain(server)}");
                Assert.That(inside.Transactions.Select(t => t.Tls),     Is.EqualTo(new[] { true }),     Explain(server));
            });

        }

        #endregion

        #region O-46: "TLS-Required: No"

        [TestCase(BrokenHandshake.Alert,   TestName = "A_message_with_TLS_Required_No_goes_out_although_the_TLS_handshake_fails(a fatal alert)")]
        [TestCase(BrokenHandshake.NoTls,   TestName = "A_message_with_TLS_Required_No_goes_out_although_the_TLS_handshake_fails(no TLS at all)")]
        [TestCase(BrokenHandshake.Closed,  TestName = "A_message_with_TLS_Required_No_goes_out_although_the_TLS_handshake_fails(the connection closed)")]
        [Description("RFC 8689 §4.2.2: \"When sending such a message, the sending (client) MTA MUST: ... Attempt to negotiate STARTTLS if possible, and follow any policy published by the recipient domain, but do not fail if this is unsuccessful\"; §3: \"The SMTP client SHOULD attempt to send the message regardless of its ability to negotiate STARTTLS with the SMTP server\"")]
        [Property("Finding", "O-46")]
        public async Task A_message_with_TLS_Required_No_goes_out_although_the_TLS_handshake_fails(BrokenHandshake How)
        {

            var script = WithBroken(How);
            await using var server = ScriptedSmtpServer.Start(script);

            var (result, _, explanation) = await SendThrough(server, TlsOptional("you@outbound.test"));

            Assert.Multiple(() => {
                Assert.That(script.Commands.Select(c => c.Line),  Does.Contain("STARTTLS"),          "TLS was tried" + explanation);
                Assert.That(result.Status,                        Is.EqualTo(SendStatus.Success),    explanation);
                Assert.That(InCleartext(script),                  Is.EqualTo(1),                     "one message, in cleartext" + explanation);
            });

        }


        [TestCase(BrokenHandshake.Alert,   "an enforce policy")]
        [TestCase(BrokenHandshake.Closed,  "an enforce policy")]
        [TestCase(BrokenHandshake.Alert,   "RequireStartTls")]
        [TestCase(BrokenHandshake.Closed,  "RequireStartTls")]
        [TestCase(BrokenHandshake.Alert,   "REQUIRETLS")]
        [TestCase(BrokenHandshake.Closed,  "REQUIRETLS")]
        [Description("RFC 8461 §5, RFC 8689 §4.2.1: a message that has to go over TLS never goes without it, however the handshake failed - a guard")]
        [Property("Finding", "O-46")]
        public async Task A_message_that_needs_TLS_does_not_go_without_it_after_a_failed_handshake(BrokenHandshake How, String Because)
        {

            var script = WithBroken(How);
            await using var server = ScriptedSmtpServer.Start(script);

            var (result, _, explanation) = await SendThrough(server,
                                                             Envelope([ "you@outbound.test" ], RequireTls: Because == "REQUIRETLS"),
                                                             StsMode:    Because == "an enforce policy" ? "enforce" : null,
                                                             Configure:  config => Because == "RequireStartTls" ? config with { RequireStartTls = true } : config);

            Assert.Multiple(() => {
                Assert.That(result.Status,        Is.Not.EqualTo(SendStatus.Success),  explanation);
                Assert.That(script.Transactions,  Is.Empty,                            "no MAIL" + explanation);
            });

        }

        #endregion

        #region O-47: opportunistic TLS

        [TestCase(BrokenHandshake.Alert,   null,       TestName = "Opportunistic_TLS_that_fails_does_not_keep_the_message(a fatal alert)")]
        [TestCase(BrokenHandshake.Closed,  null,       TestName = "Opportunistic_TLS_that_fails_does_not_keep_the_message(the connection closed)")]
        [TestCase(BrokenHandshake.Alert,   "testing",  TestName = "Opportunistic_TLS_that_fails_does_not_keep_the_message(a fatal alert, an MTA-STS policy in testing)")]
        [Description("RFC 7435 §4: \"it is common for a client MTA to fall back to cleartext when the TLS handshake fails, or when TLS fails during message transmission. This is a reasonable trade-off, since STARTTLS only protects against passive attacks\"; RFC 8461 §5, testing: \"in any case, messages may be delivered as though there were no MTA-STS validation failure\"")]
        [Property("Finding", "O-47")]
        public async Task Opportunistic_TLS_that_fails_does_not_keep_the_message(BrokenHandshake How, String? StsMode)
        {

            var script = WithBroken(How);
            await using var server = ScriptedSmtpServer.Start(script);

            var (result, _, explanation) = await SendThrough(server, Envelope([ "you@outbound.test" ]), StsMode);

            Assert.Multiple(() => {
                Assert.That(result.Status,        Is.EqualTo(SendStatus.Success),  explanation);
                Assert.That(InCleartext(script),  Is.EqualTo(1),                   "one message, in cleartext" + explanation);
            });

        }


        [Test(Description = "RFC 3207 §4: a STARTTLS that is refused for now leaves it to the client \"whether to send the message anyway with no TLS encryption\" - the relay does, without a policy: what it does after a 454, a guard")]
        [Property("Finding", "O-47")]
        public async Task A_refused_STARTTLS_does_not_keep_the_message()
        {

            var script = new SmtpServerScript {
                             Certificate    = TestCertificate.CreateServerCertificate("localhost"),
                             StartTlsReply  = "454 4.7.0 TLS not available due to temporary reason"
                         };
            await using var server = ScriptedSmtpServer.Start(script);

            var (result, _, explanation) = await SendThrough(server, Envelope([ "you@outbound.test" ]));

            Assert.Multiple(() => {
                Assert.That(result.Status,        Is.EqualTo(SendStatus.Success),  explanation);
                Assert.That(InCleartext(script),  Is.EqualTo(1),                   explanation);
            });

        }

        #endregion

        #region T-13: a failed handshake in the TLS report

        [TestCase(BrokenHandshake.Alert,   TestName = "A_failed_TLS_handshake_is_reported_as_a_validation_failure(a fatal alert)")]
        [TestCase(BrokenHandshake.NoTls,   TestName = "A_failed_TLS_handshake_is_reported_as_a_validation_failure(no TLS at all)")]
        [TestCase(BrokenHandshake.Closed,  TestName = "A_failed_TLS_handshake_is_reported_as_a_validation_failure(the connection closed)")]
        [Description("RFC 8460 §4.4: \"total-failure-session-count\" is the count \"of failures to negotiate a TLS-enabled connection to the receiving site\"; §4.3.3: \"When a negotiation failure cannot be categorized into one of the \"Negotiation Failures\" stated above, the reporter SHOULD use the \"validation-failure\" category\", and \"SHOULD also use \"failure-reason-code\"\" - no certificate was seen, so none was not trusted")]
        [Property("Finding", "T-13")]
        public async Task A_failed_TLS_handshake_is_reported_as_a_validation_failure(BrokenHandshake How)
        {

            var script = WithBroken(How);
            await using var server = ScriptedSmtpServer.Start(script);

            var (_, events, explanation) = await SendThrough(server, Envelope([ "you@outbound.test" ]), "enforce");

            Assert.That(events.Select(e => (e.Success, e.PolicyType, e.FailureType, HasReason: e.FailureReasonCode is { Length: > 0 })),
                        Is.EqualTo(new[] { (false, TlsRptPolicyType.Sts, (String?) "validation-failure", true) }),
                        explanation);

        }

        #endregion

    }

}
